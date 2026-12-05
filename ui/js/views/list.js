// Cleanup List v2: Single-scroll table, Group-By (Flat | Category | Project),
// Tool SVG Badges, proportional inline size bars, j/k/Space/Enter keyboard navigation,
// and click-to-inspect wiring for the Slide-Over Item Detail Inspector.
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
import { renderIcon, getCategoryIcon, getItemToolIcon } from '../icons.js';
import {
  CATEGORY_ORDER,
  getState,
  setState,
  setFilters,
  getFilteredItems,
  isItemBlocked,
  toggleItemSelection
} from '../state.js';

let activeKeydownHandler = null;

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

function setListState(patch) {
  setState(
    {
      list: {
        ...getState().list,
        ...patch
      }
    },
    'list'
  );
}

/**
 * Pure grouping helper for Flat | By Category | By Project views.
 */
export function buildListGroups(items, groupBy = 'flat') {
  if (!Array.isArray(items) || items.length === 0) return [];
  if (groupBy === 'flat') {
    return [{ key: '__flat__', kind: 'flat', label: '', sublabel: '', cat: null, items }];
  }

  if (groupBy === 'category') {
    const groups = [];
    for (const cat of CATEGORY_ORDER) {
      const subset = items.filter((i) => i.category === cat);
      if (subset.length === 0) continue;
      const reclaimable = subset.reduce((acc, i) => acc + (i.size?.reclaimableNowBytes || 0), 0);
      const physical = subset.reduce((acc, i) => acc + (i.size?.physicalBytes || 0), 0);
      groups.push({
        key: `cat:${cat}`,
        kind: 'category',
        cat,
        label: t(`categories.${cat}`),
        sublabel: '',
        reclaimable,
        physical,
        items: subset
      });
    }
    return groups;
  }

  // Group by projectRoot (workspace folders first by reclaimable desc, global caches last)
  const map = new Map();
  for (const item of items) {
    const root = item.projectRoot || '__global__';
    if (!map.has(root)) {
      map.set(root, []);
    }
    map.get(root).push(item);
  }

  const groups = [];
  for (const [root, subset] of map.entries()) {
    const isGlobal = root === '__global__';
    const leaf = isGlobal ? t('list.groupGlobal') : root.split(/[\\/]/).filter(Boolean).pop() || root;
    const reclaimable = subset.reduce((acc, i) => acc + (i.size?.reclaimableNowBytes || 0), 0);
    const physical = subset.reduce((acc, i) => acc + (i.size?.physicalBytes || 0), 0);
    groups.push({
      key: `proj:${root}`,
      kind: isGlobal ? 'global' : 'project',
      cat: null,
      label: leaf,
      sublabel: isGlobal ? '' : root,
      reclaimable,
      physical,
      isGlobal,
      items: subset
    });
  }

  groups.sort((a, b) => {
    if (a.isGlobal !== b.isGlobal) return a.isGlobal ? 1 : -1;
    return b.reclaimable - a.reclaimable || b.physical - a.physical;
  });

  return groups;
}

function renderItemRow(item, ctx) {
  const { selectedIds, whitelistSet, maxVisibleBytes, focusedItemId } = ctx;
  const blocked = isItemBlocked(item);
  const checked = selectedIds.has(item.id);
  const focused = focusedItemId === item.id;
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
  const barVal = reclaim > 0 ? reclaim : physical;
  const barPct = Math.max(3, Math.min(100, Math.round((barVal / maxVisibleBytes) * 100)));
  const canReveal = Boolean(item.path && !item.path.startsWith('docker://'));

  return `
    <tr
      class="list-item-row cat-${escapeHtml(item.category)} ${checked ? 'row-selected' : ''} ${blocked ? 'row-blocked' : ''} ${focused ? 'row-focused' : ''}"
      data-row-item-id="${escapeHtml(item.id)}"
    >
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
        <div class="list-target-wrap" data-inspect-item="${escapeHtml(item.id)}">
          ${getItemToolIcon(item)}
          <div class="item-cell">
            <div class="item-cell-top">
              <span class="item-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>
              ${isMcp ? `<span class="chip chip-mcp">MCP</span>` : ''}
              ${strategyBadgeHtml(item.strategy)}
              ${size.cowEstimated ? `<span class="chip chip-cow">CoW</span>` : ''}
            </div>
            <div class="item-path mono" title="${escapeHtml(item.path)}">${escapeHtml(middleEllipsis(item.displayPath || item.path, 54))}</div>
          </div>
        </div>
      </td>
      <td>
        <span class="cat-pill cat-${escapeHtml(item.category)}" title="${escapeHtml(t('categories.' + item.category))}">
          <span class="cat-dot"></span>
          <span class="cat-pill-label">${escapeHtml(t('categories.' + item.category + 'Short'))}</span>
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
          <span class="size-primary mono tabular">${escapeHtml(formatBytes(reclaim > 0 ? reclaim : physical))}</span>
          <div class="size-bar-track" aria-hidden="true">
            <div class="size-bar-fill" style="width:${barPct}%"></div>
          </div>
          <span class="size-secondary mono tabular">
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
        <span class="list-mtime tabular">${escapeHtml(formatRelativeTime(item.lastModifiedMs))}</span>
      </td>
      <td class="col-right">
        <div class="row-actions">
          <button
            type="button"
            class="btn-icon-only"
            data-inspect-item="${escapeHtml(item.id)}"
            title="${escapeHtml(t('list.inspect'))}"
            aria-label="${escapeHtml(t('list.inspect'))}"
          >
            ${renderIcon('eye', '', 14)}
          </button>
          <button
            type="button"
            class="btn-icon-only"
            data-reveal-path="${escapeHtml(item.path)}"
            title="${escapeHtml(t('list.reveal'))}"
            aria-label="${escapeHtml(t('list.reveal'))}"
            ${canReveal ? '' : 'disabled'}
          >
            ${renderIcon('folder', '', 14)}
          </button>
          <button
            type="button"
            class="btn-icon-only"
            data-whitelist-path="${escapeHtml(item.path)}"
            title="${escapeHtml(t('list.whitelist'))}"
            aria-label="${escapeHtml(t('list.whitelist'))}"
            ${isWhitelisted || !canReveal ? 'disabled' : ''}
          >
            ${renderIcon('shieldCheck', '', 14)}
          </button>
        </div>
      </td>
    </tr>
  `;
}

function renderTableMarkup(state) {
  const { scanReport, filters, selectedIds, config, list } = state;
  const items = getFilteredItems(scanReport, filters);
  const selectableItems = items.filter((i) => !isItemBlocked(i));
  const allVisibleSelected =
    selectableItems.length > 0 && selectableItems.every((i) => selectedIds.has(i.id));
  const someVisibleSelected =
    !allVisibleSelected && selectableItems.some((i) => selectedIds.has(i.id));

  if (items.length === 0) {
    return `
      <div class="empty-state empty-state-table">
        <div class="empty-icon" aria-hidden="true">${renderIcon('filter', '', 22)}</div>
        <h3 class="empty-title">${escapeHtml(t('list.noMatchesTitle'))}</h3>
        <p class="empty-desc">${escapeHtml(t('list.noMatchesDesc'))}</p>
        <button type="button" class="btn btn-secondary btn-sm" data-action="reset-filters">${escapeHtml(t('list.resetFilters'))}</button>
      </div>
    `;
  }

  const whitelistSet = new Set(config?.whitelistPaths || []);
  const maxVisibleBytes = Math.max(
    1,
    ...items.map((it) => Math.max(it.size?.reclaimableNowBytes || 0, it.size?.physicalBytes || 0))
  );
  const groupBy = list?.groupBy || 'flat';
  const collapsed = list?.collapsedGroups || new Set();
  const focusedItemId = list?.focusedItemId || null;
  const groups = buildListGroups(items, groupBy);

  const rowCtx = { selectedIds, whitelistSet, maxVisibleBytes, focusedItemId };
  const bodyChunks = [];

  for (const grp of groups) {
    const isCollapsed = grp.kind !== 'flat' && collapsed.has(grp.key);
    if (grp.kind !== 'flat') {
      const iconHtml =
        grp.kind === 'category'
          ? getCategoryIcon(grp.cat, '', 14)
          : grp.kind === 'global'
          ? renderIcon('sparkles', '', 14)
          : renderIcon('folderOpen', '', 14);
      const toneCls = grp.cat ? `cat-${grp.cat}` : '';

      bodyChunks.push(`
        <tr class="list-group-row ${toneCls} ${isCollapsed ? 'is-collapsed' : ''}" data-toggle-group="${escapeHtml(grp.key)}">
          <td colspan="8">
            <div class="list-group-header">
              <div class="list-group-left">
                <span class="list-group-chevron" aria-hidden="true">${renderIcon('chevronDown', '', 13)}</span>
                <span class="list-group-icon" aria-hidden="true">${iconHtml}</span>
                <span class="list-group-title">${escapeHtml(grp.label)}</span>
                ${grp.sublabel ? `<span class="list-group-sub mono">${escapeHtml(middleEllipsis(grp.sublabel, 48))}</span>` : ''}
                <span class="chip chip-neutral tabular">${escapeHtml(t('dashboard.itemsCount', { count: grp.items.length }))}</span>
              </div>
              <div class="list-group-right mono tabular">
                <span class="list-group-subtotal">${escapeHtml(formatBytes(grp.reclaimable, 1))}</span>
                <span class="list-group-phys">/ ${escapeHtml(formatBytes(grp.physical, 1))}</span>
              </div>
            </div>
          </td>
        </tr>
      `);
    }

    if (!isCollapsed) {
      for (const item of grp.items) {
        bodyChunks.push(renderItemRow(item, rowCtx));
      }
    }
  }

  return `
    <div class="table-card table-card-single-scroll">
      <div class="table-wrap table-scroll-x">
        <table class="data-table">
          <colgroup>
            <col style="width:36px" />
            <col />
            <col style="width:132px" />
            <col style="width:98px" />
            <col style="width:146px" />
            <col class="col-size" style="width:158px" />
            <col style="width:74px" />
            <col style="width:94px" />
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
            ${bodyChunks.join('')}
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

export function cleanupListObservers() {
  if (activeKeydownHandler) {
    document.removeEventListener('keydown', activeKeydownHandler);
    activeKeydownHandler = null;
  }
}

function bindKeyboardNav(container, callbacks) {
  cleanupListObservers();

  activeKeydownHandler = (e) => {
    const state = getState();
    if (state.activeView !== 'list') return;
    if (state.drawer?.open || state.inspector?.open) return;

    const palRoot = document.getElementById('command-palette-host');
    if (palRoot && !palRoot.classList.contains('hidden')) return;

    const tag = document.activeElement?.tagName;
    if (
      tag === 'INPUT' ||
      tag === 'TEXTAREA' ||
      tag === 'SELECT' ||
      document.activeElement?.isContentEditable
    ) {
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;

    const rows = Array.from(container.querySelectorAll('tr.list-item-row[data-row-item-id]'));
    if (rows.length === 0) return;

    const currentId = state.list?.focusedItemId;
    let idx = rows.findIndex((r) => r.getAttribute('data-row-item-id') === currentId);

    if (e.key === 'j' || e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = idx < 0 ? 0 : Math.min(rows.length - 1, idx + 1);
      const nextRow = rows[nextIdx];
      const nextId = nextRow.getAttribute('data-row-item-id');
      rows.forEach((r) => r.classList.toggle('row-focused', r === nextRow));
      state.list.focusedItemId = nextId;
      nextRow.scrollIntoView({ block: 'nearest' });
      return;
    }

    if (e.key === 'k' || e.key === 'ArrowUp') {
      e.preventDefault();
      const prevIdx = idx <= 0 ? 0 : idx - 1;
      const prevRow = rows[prevIdx];
      const prevId = prevRow.getAttribute('data-row-item-id');
      rows.forEach((r) => r.classList.toggle('row-focused', r === prevRow));
      state.list.focusedItemId = prevId;
      prevRow.scrollIntoView({ block: 'nearest' });
      return;
    }

    if (e.key === ' ' && idx >= 0) {
      e.preventDefault();
      const targetId = rows[idx].getAttribute('data-row-item-id');
      if (targetId) toggleItemSelection(targetId);
      return;
    }

    if (e.key === 'Enter' && idx >= 0) {
      e.preventDefault();
      const targetId = rows[idx].getAttribute('data-row-item-id');
      const item = (state.scanReport?.items || []).find((i) => i.id === targetId);
      if (item && typeof callbacks.inspectItem === 'function') {
        callbacks.inspectItem(item);
      }
    }
  };

  document.addEventListener('keydown', activeKeydownHandler);
}

export function renderList(container, callbacks) {
  cleanupListObservers();
  const state = getState();
  const { scanReport, filters, list } = state;

  if (!scanReport || !scanReport.items) {
    container.innerHTML = `
      <div class="view-container">
        <div class="empty-state anim-enter">
          <div class="empty-icon" aria-hidden="true">${renderIcon('list', '', 24)}</div>
          <h2 class="empty-title">${escapeHtml(t('dashboard.emptyTitle'))}</h2>
          <p class="empty-desc">${escapeHtml(t('dashboard.emptyDesc'))}</p>
          <button type="button" class="btn btn-primary" data-action="start-scan">
            <span class="btn-icon" aria-hidden="true">${renderIcon('scan', '', 14)}</span>
            <span>${escapeHtml(t('toolbar.scan'))}</span>
          </button>
        </div>
      </div>
    `;
    container.onclick = (e) => {
      if (e.target.closest('[data-action="start-scan"]')) callbacks.runScan();
    };
    return;
  }

  // Preserve search focus if re-rendering while user types in #list-search-input
  const existingInput = container.querySelector('#list-search-input');
  const hadSearchFocus = existingInput && document.activeElement === existingInput;
  const cursorPos = hadSearchFocus ? existingInput.selectionStart : null;

  const catCounts = new Map();
  for (const item of scanReport.items) {
    catCounts.set(item.category, (catCounts.get(item.category) || 0) + 1);
  }

  const groupBy = list?.groupBy || 'flat';

  const categoryPills = [
    `<button type="button" class="filter-pill ${filters.category === 'all' ? 'active' : ''}" data-filter-cat="all">
      ${escapeHtml(t('categories.all'))} <span class="mono tabular">(${scanReport.items.length})</span>
    </button>`,
    ...CATEGORY_ORDER.map(
      (cat) => `
      <button type="button" class="filter-pill ${filters.category === cat ? 'active' : ''}" data-filter-cat="${cat}">
        <span class="cat-dot cat-${cat}"></span>
        <span>${escapeHtml(t('categories.' + cat))}</span>
        <span class="mono tabular">(${catCounts.get(cat) || 0})</span>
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
    <div class="view-container list-view-container">
      <section class="filter-panel" aria-label="Filters">
        <div class="filter-row">
          <div class="search-box">
            <span class="search-box-icon" aria-hidden="true">${renderIcon('search', '', 14)}</span>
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
            <div class="segmented-control" role="group" aria-label="Group rows by">
              <button type="button" class="seg-btn ${groupBy === 'flat' ? 'active' : ''}" data-group-by="flat">${escapeHtml(t('list.groupFlat'))}</button>
              <button type="button" class="seg-btn ${groupBy === 'category' ? 'active' : ''}" data-group-by="category">${escapeHtml(t('list.groupCategory'))}</button>
              <button type="button" class="seg-btn ${groupBy === 'project' ? 'active' : ''}" data-group-by="project">${escapeHtml(t('list.groupProject'))}</button>
            </div>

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
            <button type="button" class="icon-btn" data-action="toggle-sort-dir" title="Toggle sort order" aria-label="Toggle sort order">
              ${renderIcon(filters.sortDir === 'asc' ? 'arrowUp' : 'arrowDown', '', 14)}
            </button>
          </div>
        </div>

        <div class="filter-row">
          <div class="pill-group">${categoryPills}</div>
          <div class="pill-group">
            ${riskPills}
            <span class="list-kbd-hint">${escapeHtml(t('list.kbdHint'))}</span>
          </div>
        </div>
      </section>

      <div id="list-table-container">
        ${renderTableMarkup(state)}
      </div>
    </div>
  `;

  syncMasterCheckbox(container);
  bindKeyboardNav(container, callbacks);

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

  const itemMap = new Map((scanReport.items || []).map((i) => [i.id, i]));

  container.onclick = (e) => {
    const groupBtn = e.target.closest('[data-group-by]');
    if (groupBtn) {
      const nextGroup = groupBtn.getAttribute('data-group-by');
      if (nextGroup !== getState().list?.groupBy) {
        setListState({ groupBy: nextGroup, collapsedGroups: new Set() });
      }
      return;
    }

    const toggleGroupRow = e.target.closest('[data-toggle-group]');
    if (toggleGroupRow) {
      const key = toggleGroupRow.getAttribute('data-toggle-group');
      const next = new Set(getState().list?.collapsedGroups || []);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      setListState({ collapsedGroups: next });
      return;
    }

    const safetyBtn = e.target.closest('[data-safety-popover]');
    if (safetyBtn) {
      e.stopPropagation();
      callbacks.showSafetyPopover(safetyBtn.getAttribute('data-safety-popover'), safetyBtn);
      return;
    }

    const revealBtn = e.target.closest('[data-reveal-path]');
    if (revealBtn) {
      e.stopPropagation();
      callbacks.revealPath(revealBtn.getAttribute('data-reveal-path'));
      return;
    }

    const wlBtn = e.target.closest('[data-whitelist-path]');
    if (wlBtn) {
      e.stopPropagation();
      callbacks.addWhitelist(wlBtn.getAttribute('data-whitelist-path'));
      return;
    }

    const inspectEl = e.target.closest('[data-inspect-item]');
    if (inspectEl) {
      e.stopPropagation();
      const id = inspectEl.getAttribute('data-inspect-item');
      const item = itemMap.get(id);
      if (item && typeof callbacks.inspectItem === 'function') {
        getState().list.focusedItemId = id;
        callbacks.inspectItem(item);
      }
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
