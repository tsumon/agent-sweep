// Searchable, sortable, filterable Cleanup List table view.
import { t, formatSafetyReason } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  formatCount,
  formatRelativeTime,
  formatDateTime,
  middleEllipsis,
  normalizeStrategy
} from '../format.js';
import {
  CATEGORY_ORDER,
  getState,
  setState,
  setFilters,
  getFilteredItems,
  isItemBlocked,
  toggleItemSelection
} from '../state.js';

function riskShortLabel(riskTier) {
  if (riskTier === 'safeRebuildable') return t('risk.t1Short');
  if (riskTier === 'cautionHistory') return t('risk.t2Short');
  return t('risk.t3Short');
}

function strategyBadgeHtml(strategy) {
  const strat = normalizeStrategy(strategy);
  if (strat.kind === 'trash') return '';
  if (strat.kind === 'delegateCli') {
    return `<span class="chip chip-info mono" title="${escapeHtml(strat.previewCmd)}">CLI</span>`;
  }
  if (strat.kind === 'vacuumOffline') {
    return `<span class="chip chip-neutral">${escapeHtml(t('strategy.vacuumOffline'))}</span>`;
  }
  if (strat.kind === 'advisoryOnly') {
    return `<span class="chip chip-neutral">${escapeHtml(t('strategy.advisoryOnly'))}</span>`;
  }
  return '';
}

function sortArrow(filters, col) {
  if (filters.sortBy !== col) return '';
  return filters.sortDir === 'asc' ? ' ↑' : ' ↓';
}

function renderTableMarkup(state) {
  const { scanReport, filters, selectedIds, config } = state;
  const items = getFilteredItems(scanReport, filters);
  const selectableItems = items.filter((i) => !isItemBlocked(i));
  const allVisibleSelected =
    selectableItems.length > 0 && selectableItems.every((i) => selectedIds.has(i.id));
  const someVisibleSelected =
    !allVisibleSelected && selectableItems.some((i) => selectedIds.has(i.id));

  if (items.length === 0) {
    return `
      <div class="empty-state" style="border-radius:var(--radius-lg)">
        <h3 class="empty-title">${escapeHtml(t('list.noMatchesTitle'))}</h3>
        <p class="empty-desc">${escapeHtml(t('list.noMatchesDesc'))}</p>
        <button type="button" class="btn btn-secondary btn-sm" data-action="reset-filters">${escapeHtml(t('list.resetFilters'))}</button>
      </div>
    `;
  }

  const whitelistSet = new Set(config?.whitelistPaths || []);

  const rowsHtml = items
    .map((item) => {
      const blocked = isItemBlocked(item);
      const checked = selectedIds.has(item.id);
      const status = item.safety?.status || 'allow';
      const primaryReason = item.safety?.reasons?.[0]
        ? formatSafetyReason(item.safety.reasons[0]).message
        : '';
      const isMcp = Array.isArray(item.tags) && item.tags.includes('mcp');
      const isWhitelisted = whitelistSet.has(item.path);
      const strat = normalizeStrategy(item.strategy);
      const size = item.size || {};
      const reclaim = size.reclaimableNowBytes || 0;
      const physical = size.physicalBytes || 0;
      const shared = size.sharedHardlinkBytes || 0;
      const canReveal = Boolean(item.path && !item.path.startsWith('docker://'));

      return `
        <tr class="${checked ? 'row-selected' : ''} ${blocked ? 'row-blocked' : ''}">
          <td>
            <input
              type="checkbox"
              class="checkbox"
              data-toggle-item="${escapeHtml(item.id)}"
              ${checked ? 'checked' : ''}
              ${blocked ? 'disabled' : ''}
              title="${blocked ? escapeHtml(t('safety.blockedHint')) : ''}"
              aria-label="${escapeHtml(item.name)}"
            />
          </td>
          <td>
            <div class="item-cell">
              <div class="item-cell-top">
                <span class="item-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>
                ${isMcp ? `<span class="chip chip-mcp">MCP</span>` : ''}
                ${strategyBadgeHtml(item.strategy)}
                ${size.cowEstimated ? `<span class="chip chip-cow">CoW</span>` : ''}
              </div>
              <div class="item-path mono" title="${escapeHtml(item.path)}">${escapeHtml(middleEllipsis(item.displayPath || item.path, 56))}</div>
            </div>
          </td>
          <td>
            <span class="cat-pill cat-${escapeHtml(item.category)}" title="${escapeHtml(t('categories.' + item.category))}">
              <span class="cat-dot" style="background:var(--cat-color)"></span>
              <span class="cat-pill-label">${escapeHtml(t('categories.' + item.category))}</span>
            </span>
          </td>
          <td>
            <span class="chip risk-${escapeHtml(item.riskTier)}">${escapeHtml(riskShortLabel(item.riskTier))}</span>
          </td>
          <td>
            <div class="safety-cell">
              <button type="button" class="safety-chip safety-${escapeHtml(status)}" data-safety-popover="${escapeHtml(item.id)}">
                ${escapeHtml(t('safety.' + status))}
              </button>
              ${
                primaryReason
                  ? `<span class="safety-reason-inline" title="${escapeHtml(primaryReason)}">${escapeHtml(primaryReason)}</span>`
                  : ''
              }
            </div>
          </td>
          <td class="col-right">
            <div class="size-cell">
              <span class="size-primary mono">${escapeHtml(formatBytes(reclaim > 0 ? reclaim : physical))}</span>
              <span class="size-secondary mono">
                ${
                  strat.kind === 'advisoryOnly' || strat.kind === 'vacuumOffline'
                    ? escapeHtml(t('list.advisorySub'))
                    : shared > 0
                    ? escapeHtml(t('list.sharedSub', { size: formatBytes(shared) }))
                    : escapeHtml(t('list.filesUnit', { count: formatCount(size.fileCount || 0) }))
                }
              </span>
            </div>
          </td>
          <td class="col-right" title="${escapeHtml(formatDateTime(item.lastModifiedMs))}">
            <span style="font-size:12px;color:var(--text-secondary);white-space:nowrap">${escapeHtml(formatRelativeTime(item.lastModifiedMs))}</span>
          </td>
          <td class="col-right">
            <div class="row-actions">
              <button
                type="button"
                class="btn-icon-only"
                data-reveal-path="${escapeHtml(item.path)}"
                title="${escapeHtml(t('list.reveal'))}"
                aria-label="${escapeHtml(t('list.reveal'))}"
                ${canReveal ? '' : 'disabled'}
              >
                <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M2.5 4.5h4l1.2 1.5h5.8v6.5h-11z" />
                </svg>
              </button>
              <button
                type="button"
                class="btn-icon-only"
                data-whitelist-path="${escapeHtml(item.path)}"
                title="${escapeHtml(t('list.whitelist'))}"
                aria-label="${escapeHtml(t('list.whitelist'))}"
                ${isWhitelisted || !canReveal ? 'disabled' : ''}
              >
                <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M8 2L3 4.2v3.6c0 3.1 2.1 5.6 5 6.4 2.9-.8 5-3.3 5-6.4V4.2L8 2z" />
                  <path d="M5.8 8.2l1.5 1.5 3-3" />
                </svg>
              </button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');

  return `
    <div class="table-card">
      <div class="table-scroll">
        <table class="data-table">
          <colgroup>
            <col style="width:36px" />
            <col />
            <col style="width:150px" />
            <col style="width:82px" />
            <col style="width:152px" />
            <col style="width:112px" />
            <col style="width:76px" />
            <col style="width:68px" />
          </colgroup>
          <thead>
            <tr>
              <th>
                <input
                  type="checkbox"
                  id="list-select-all"
                  class="checkbox"
                  ${allVisibleSelected ? 'checked' : ''}
                  data-indeterminate="${someVisibleSelected ? '1' : '0'}"
                  ${selectableItems.length === 0 ? 'disabled' : ''}
                  aria-label="Select all visible"
                />
              </th>
              <th>
                <button type="button" class="sort-th-btn" data-sort="name">${escapeHtml(t('list.colTarget'))}${sortArrow(filters, 'name')}</button>
              </th>
              <th>${escapeHtml(t('list.colCategory'))}</th>
              <th>
                <button type="button" class="sort-th-btn" data-sort="risk">${escapeHtml(t('list.colRisk'))}${sortArrow(filters, 'risk')}</button>
              </th>
              <th>${escapeHtml(t('list.colSafety'))}</th>
              <th class="col-right">
                <button type="button" class="sort-th-btn" data-sort="reclaimable">${escapeHtml(t('list.colSize'))}${sortArrow(filters, 'reclaimable')}</button>
              </th>
              <th class="col-right">
                <button type="button" class="sort-th-btn" data-sort="mtime">${escapeHtml(t('list.colModified'))}${sortArrow(filters, 'mtime')}</button>
              </th>
              <th class="col-right">${escapeHtml(t('list.colActions'))}</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function syncMasterCheckbox(root) {
  const master = root.querySelector('#list-select-all');
  if (master) {
    master.indeterminate = master.getAttribute('data-indeterminate') === '1';
  }
}

export function renderList(container, callbacks) {
  const state = getState();
  const { scanReport, filters } = state;

  if (!scanReport || !scanReport.items) {
    container.innerHTML = `
      <div class="view-container">
        <div class="empty-state">
          <div class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <line x1="8" y1="6" x2="21" y2="6" /><line x1="8" y1="12" x2="21" y2="12" /><line x1="8" y1="18" x2="21" y2="18" />
              <circle cx="4" cy="6" r="1" fill="currentColor" /><circle cx="4" cy="12" r="1" fill="currentColor" /><circle cx="4" cy="18" r="1" fill="currentColor" />
            </svg>
          </div>
          <h2 class="empty-title">${escapeHtml(t('dashboard.emptyTitle'))}</h2>
          <p class="empty-desc">${escapeHtml(t('dashboard.emptyDesc'))}</p>
          <button type="button" class="btn btn-primary" data-action="start-scan">${escapeHtml(t('toolbar.scan'))}</button>
        </div>
      </div>
    `;
    container.onclick = (e) => {
      if (e.target.closest('[data-action="start-scan"]')) callbacks.runScan();
    };
    return;
  }

  // Preserve search focus if we are re-rendering while user types in #list-search-input
  const existingInput = container.querySelector('#list-search-input');
  const hadSearchFocus = existingInput && document.activeElement === existingInput;
  const cursorPos = hadSearchFocus ? existingInput.selectionStart : null;

  const catCounts = new Map();
  for (const item of scanReport.items) {
    catCounts.set(item.category, (catCounts.get(item.category) || 0) + 1);
  }

  const categoryPills = [
    `<button type="button" class="filter-pill ${filters.category === 'all' ? 'active' : ''}" data-filter-cat="all">
      ${escapeHtml(t('categories.all'))} <span class="mono">(${scanReport.items.length})</span>
    </button>`,
    ...CATEGORY_ORDER.map(
      (cat) => `
      <button type="button" class="filter-pill ${filters.category === cat ? 'active' : ''}" data-filter-cat="${cat}">
        <span class="cat-dot cat-${cat}" style="background:var(--cat-color)"></span>
        <span>${escapeHtml(t('categories.' + cat))}</span>
        <span class="mono">(${catCounts.get(cat) || 0})</span>
      </button>
    `
    )
  ].join('');

  const riskPills = [
    { key: 'all', label: t('risk.all') },
    { key: 'safeRebuildable', label: t('risk.t1Short') },
    { key: 'cautionHistory', label: t('risk.t2Short') },
    { key: 'highRiskExternal', label: t('risk.t3Short') }
  ]
    .map(
      (r) => `
      <button type="button" class="filter-pill ${filters.riskTier === r.key ? 'active' : ''}" data-filter-risk="${r.key}">
        ${escapeHtml(r.label)}
      </button>
    `
    )
    .join('');

  container.innerHTML = `
    <div class="view-container">
      <section class="filter-panel" aria-label="Filters">
        <div class="filter-row">
          <div class="search-box">
            <svg class="search-box-icon" viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="7" cy="7" r="4.8" /><line x1="10.8" y1="10.8" x2="14" y2="14" />
            </svg>
            <input
              type="search"
              id="list-search-input"
              class="input"
              value="${escapeHtml(filters.query)}"
              placeholder="${escapeHtml(t('list.searchPlaceholder'))}"
              autocomplete="off"
            />
          </div>

          <div class="pill-group">
            <button type="button" class="filter-pill ${filters.mcpOnly ? 'active' : ''}" data-toggle-filter="mcpOnly">
              MCP · ${escapeHtml(t('list.mcpOnly'))}
            </button>
            <button type="button" class="filter-pill ${filters.hideBlocked ? 'active' : ''}" data-toggle-filter="hideBlocked">
              ${escapeHtml(t('list.hideBlocked'))}
            </button>
            <select id="list-sort-select" class="select" aria-label="${escapeHtml(t('list.sortBy'))}">
              <option value="reclaimable" ${filters.sortBy === 'reclaimable' ? 'selected' : ''}>${escapeHtml(t('list.sortBy') + t('list.sortReclaimable'))}</option>
              <option value="physical" ${filters.sortBy === 'physical' ? 'selected' : ''}>${escapeHtml(t('list.sortBy') + t('list.sortPhysical'))}</option>
              <option value="mtime" ${filters.sortBy === 'mtime' ? 'selected' : ''}>${escapeHtml(t('list.sortBy') + t('list.sortMtime'))}</option>
              <option value="name" ${filters.sortBy === 'name' ? 'selected' : ''}>${escapeHtml(t('list.sortBy') + t('list.sortName'))}</option>
              <option value="risk" ${filters.sortBy === 'risk' ? 'selected' : ''}>${escapeHtml(t('list.sortBy') + t('list.sortRisk'))}</option>
            </select>
            <button type="button" class="icon-btn" data-action="toggle-sort-dir" title="Toggle sort order">
              ${filters.sortDir === 'asc' ? '↑' : '↓'}
            </button>
          </div>
        </div>

        <div class="filter-row">
          <div class="pill-group">${categoryPills}</div>
          <div class="pill-group">${riskPills}</div>
        </div>
      </section>

      <div id="list-table-container">
        ${renderTableMarkup(state)}
      </div>
    </div>
  `;

  syncMasterCheckbox(container);

  if (hadSearchFocus) {
    const newInput = container.querySelector('#list-search-input');
    if (newInput) {
      newInput.focus();
      if (cursorPos !== null) {
        newInput.setSelectionRange(cursorPos, cursorPos);
      }
    }
  }

  const searchInput = container.querySelector('#list-search-input');
  searchInput?.addEventListener('input', (e) => {
    setFilters({ query: e.target.value });
  });

  const sortSelect = container.querySelector('#list-sort-select');
  sortSelect?.addEventListener('change', (e) => {
    setFilters({ sortBy: e.target.value });
  });

  container.onclick = (e) => {
    const safetyBtn = e.target.closest('[data-safety-popover]');
    if (safetyBtn) {
      e.stopPropagation();
      callbacks.showSafetyPopover(safetyBtn.getAttribute('data-safety-popover'), safetyBtn);
      return;
    }

    const catBtn = e.target.closest('[data-filter-cat]');
    if (catBtn) {
      setFilters({ category: catBtn.getAttribute('data-filter-cat') });
      return;
    }

    const riskBtn = e.target.closest('[data-filter-risk]');
    if (riskBtn) {
      setFilters({ riskTier: riskBtn.getAttribute('data-filter-risk') });
      return;
    }

    const toggleBtn = e.target.closest('[data-toggle-filter]');
    if (toggleBtn) {
      const key = toggleBtn.getAttribute('data-toggle-filter');
      const cur = getState().filters[key];
      setFilters({ [key]: !cur });
      return;
    }

    const sortCol = e.target.closest('[data-sort]');
    if (sortCol) {
      const col = sortCol.getAttribute('data-sort');
      const cur = getState().filters;
      if (cur.sortBy === col) {
        setFilters({ sortDir: cur.sortDir === 'desc' ? 'asc' : 'desc' });
      } else {
        setFilters({ sortBy: col, sortDir: col === 'name' || col === 'risk' ? 'asc' : 'desc' });
      }
      return;
    }

    const revealBtn = e.target.closest('[data-reveal-path]');
    if (revealBtn) {
      callbacks.revealPath(revealBtn.getAttribute('data-reveal-path'));
      return;
    }

    const wlBtn = e.target.closest('[data-whitelist-path]');
    if (wlBtn) {
      callbacks.addWhitelist(wlBtn.getAttribute('data-whitelist-path'));
      return;
    }

    const actionEl = e.target.closest('[data-action]');
    if (actionEl) {
      const act = actionEl.getAttribute('data-action');
      if (act === 'toggle-sort-dir') {
        const cur = getState().filters;
        setFilters({ sortDir: cur.sortDir === 'desc' ? 'asc' : 'desc' });
      } else if (act === 'reset-filters') {
        setFilters({
          category: 'all',
          riskTier: 'all',
          mcpOnly: false,
          hideBlocked: false,
          query: ''
        });
      }
    }
  };

  container.onchange = (e) => {
    if (e.target.id === 'list-select-all') {
      const visibleSelectable = getFilteredItems().filter((i) => !isItemBlocked(i));
      const next = new Set(getState().selectedIds);
      if (e.target.checked) {
        for (const item of visibleSelectable) next.add(item.id);
      } else {
        for (const item of visibleSelectable) next.delete(item.id);
      }
      setState({ selectedIds: next }, 'selection');
      return;
    }

    const itemCb = e.target.closest('input[data-toggle-item]');
    if (itemCb) {
      toggleItemSelection(itemCb.getAttribute('data-toggle-item'));
    }
  };
}
