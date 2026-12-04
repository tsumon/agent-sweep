// Overview Dashboard view: hero space readout, stacked category bar, 4-category cards,
// top space hogs mini-list, and non-blocking OS/VM advisory banners.
import { t, getGuidance, formatDoctorNotice } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  formatCount,
  middleEllipsis,
  normalizeStrategy
} from '../format.js';
import {
  CATEGORY_ORDER,
  getState,
  setState,
  isItemBlocked,
  toggleItemSelection
} from '../state.js';

const CATEGORY_ICONS = {
  agentData: `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10 3a4.5 4.5 0 0 1 4.5 4.5v1a3.5 3.5 0 0 1 2 3.2A3.3 3.3 0 0 1 13.2 15H6.8a3.3 3.3 0 0 1-3.3-3.3 3.5 3.5 0 0 1 2-3.2v-1A4.5 4.5 0 0 1 10 3z"/><circle cx="8" cy="10.2" r="0.9" fill="currentColor" stroke="none"/><circle cx="12" cy="10.2" r="0.9" fill="currentColor" stroke="none"/></svg>`,
  projectBuilds: `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6.5L10 3l7 3.5-7 3.5-7-3.5z"/><path d="M3 10.5l7 3.5 7-3.5"/><path d="M3 14.5l7 3.5 7-3.5"/></svg>`,
  toolCaches: `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="4" rx="1.2"/><rect x="3" y="10" width="14" height="6" rx="1.2"/><line x1="7" y1="13" x2="10" y2="13"/></svg>`,
  modelsDocker: `<svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="7" width="4" height="3.5" rx="0.6"/><rect x="8" y="7" width="4" height="3.5" rx="0.6"/><rect x="8" y="3" width="4" height="3.5" rx="0.6"/><path d="M2.5 11.5h15c-.4 3.3-2.9 5.5-7.3 5.5-4.3 0-7.2-2-7.7-5.5z"/></svg>`
};

function riskShortLabel(riskTier) {
  if (riskTier === 'safeRebuildable') return t('risk.t1Short');
  if (riskTier === 'cautionHistory') return t('risk.t2Short');
  return t('risk.t3Short');
}

function renderAdvisories(state) {
  const banners = [];
  const { doctor, scanReport, isMockMode, dismissedBanners } = state;

  if (isMockMode && !dismissedBanners.has('demo')) {
    banners.push(`
      <div class="banner banner-info">
        <div class="banner-body">
          <span class="banner-icon" aria-hidden="true">
            <svg viewBox="0 0 18 18" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="9" cy="9" r="7" /><line x1="9" y1="8" x2="9" y2="12.2" /><circle cx="9" cy="5.7" r="0.8" fill="currentColor" stroke="none" />
            </svg>
          </span>
          <div>
            <p class="banner-title">${escapeHtml(t('app.demoBannerTitle'))}</p>
            <p class="banner-text">${escapeHtml(t('app.demoBannerDesc'))}</p>
          </div>
        </div>
        <div class="banner-actions">
          <button type="button" class="btn btn-ghost btn-xs" data-dismiss-banner="demo">${escapeHtml(t('preview.close'))}</button>
        </div>
      </div>
    `);
  }

  const skippedCount = scanReport?.skippedPermissions?.length || 0;
  const needsFda = doctor?.os === 'macos' && doctor?.hasFullDiskAccess === false;
  if ((needsFda || skippedCount > 0) && !dismissedBanners.has('fda')) {
    const skippedListHtml =
      skippedCount > 0
        ? `<details style="margin-top:6px"><summary style="cursor:pointer;font-size:11.5px;color:var(--text-secondary)">${escapeHtml(
            t('dashboard.skippedPathsToggle', { count: skippedCount })
          )}</summary><div class="mono" style="margin-top:4px;font-size:11px;color:var(--text-muted)">${scanReport.skippedPermissions
            .map((p) => `<div>${escapeHtml(p)}</div>`)
            .join('')}</div></details>`
        : '';

    banners.push(`
      <div class="banner banner-warn">
        <div class="banner-body">
          <span class="banner-icon" aria-hidden="true">
            <svg viewBox="0 0 18 18" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
              <path d="M9 2.5L2 15h14L9 2.5z" /><line x1="9" y1="7.2" x2="9" y2="10.8" /><circle cx="9" cy="13" r="0.8" fill="currentColor" stroke="none" />
            </svg>
          </span>
          <div>
            <p class="banner-title">${escapeHtml(t('dashboard.fdaTitle'))}</p>
            <p class="banner-text">${escapeHtml(t('dashboard.fdaDesc', { count: skippedCount }))}</p>
            ${skippedListHtml}
          </div>
        </div>
        <div class="banner-actions">
          ${
            needsFda
              ? `<button type="button" class="btn btn-secondary btn-xs" data-action="open-fda">${escapeHtml(
                  t('dashboard.fdaButton')
                )}</button>`
              : ''
          }
          <button type="button" class="btn btn-ghost btn-xs" data-dismiss-banner="fda">${escapeHtml(t('preview.close'))}</button>
        </div>
      </div>
    `);
  }

  const vmItems = (scanReport?.items || []).filter((item) => {
    const strat = normalizeStrategy(item.strategy);
    return strat.kind === 'advisoryOnly' || (item.tags || []).includes('vm-disk');
  });

  if (vmItems.length > 0 && !dismissedBanners.has('vm')) {
    const first = vmItems[0];
    const strat = normalizeStrategy(first.strategy);
    const guide = getGuidance(strat.guidanceKey || 'docker_raw_macos');
    banners.push(`
      <div class="banner banner-info">
        <div class="banner-body">
          <span class="banner-icon" aria-hidden="true">
            <svg viewBox="0 0 18 18" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
              <rect x="2.5" y="4" width="13" height="10" rx="2" /><line x1="2.5" y1="9" x2="15.5" y2="9" />
            </svg>
          </span>
          <div>
            <p class="banner-title">${escapeHtml(guide.title || t('dashboard.vmAdvisoryTitle'))}</p>
            <p class="banner-text">
              <strong>${escapeHtml(first.displayPath)}</strong> —
              ${escapeHtml(t('dashboard.physicalOnDisk'))}: <span class="mono">${escapeHtml(formatBytes(first.size?.physicalBytes))}</span> /
              ${escapeHtml(t('dashboard.logicalSize'))}: <span class="mono">${escapeHtml(formatBytes(first.size?.logicalBytes))}</span>.
              ${escapeHtml(guide.steps || t('dashboard.vmAdvisoryDesc'))}
            </p>
          </div>
        </div>
        <div class="banner-actions">
          <button type="button" class="btn btn-ghost btn-xs" data-dismiss-banner="vm">${escapeHtml(t('preview.close'))}</button>
        </div>
      </div>
    `);
  }

  // Surface non-duplicate System Doctor notices (e.g. scan_roots_empty, vm_disk_compaction)
  const extraDoctorNotices = (doctor?.notices || []).filter((n) => {
    if (!n || !n.code) return false;
    const code = String(n.code).toLowerCase();
    if (code === 'macos_fda_missing') return false;
    if (code === 'vm_disk_compaction' && vmItems.length > 0) return false;
    return !dismissedBanners.has(`notice:${code}`);
  });

  for (const notice of extraDoctorNotices) {
    const code = String(notice.code).toLowerCase();
    const localized = formatDoctorNotice(notice);
    const bannerClass = notice.severity === 'warn' ? 'banner-warn' : 'banner-info';
    banners.push(`
      <div class="banner ${bannerClass}">
        <div class="banner-body">
          <span class="banner-icon" aria-hidden="true">
            <svg viewBox="0 0 18 18" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="9" cy="9" r="7" /><line x1="9" y1="8" x2="9" y2="12.2" /><circle cx="9" cy="5.7" r="0.8" fill="currentColor" stroke="none" />
            </svg>
          </span>
          <div>
            <p class="banner-title">${escapeHtml(localized.title)}</p>
            <p class="banner-text">${escapeHtml(localized.detail)}</p>
          </div>
        </div>
        <div class="banner-actions">
          ${
            code === 'scan_roots_empty'
              ? `<button type="button" class="btn btn-secondary btn-xs" data-action="open-settings">${escapeHtml(t('nav.settings'))}</button>`
              : ''
          }
          <button type="button" class="btn btn-ghost btn-xs" data-dismiss-banner="notice:${escapeHtml(code)}">${escapeHtml(t('preview.close'))}</button>
        </div>
      </div>
    `);
  }

  if (banners.length === 0) return '';
  return `<section class="advisory-stack" aria-label="Advisories">${banners.join('')}</section>`;
}

export function renderDashboard(container, callbacks) {
  const state = getState();
  const { scanReport, scanStatus, selectedIds } = state;

  if (!scanReport) {
    container.innerHTML = `
      <div class="view-container">
        ${renderAdvisories(state)}
        <div class="empty-state">
          <div class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="11" cy="11" r="7" /><line x1="20" y1="20" x2="16.2" y2="16.2" />
            </svg>
          </div>
          <h2 class="empty-title">${escapeHtml(t('dashboard.emptyTitle'))}</h2>
          <p class="empty-desc">${escapeHtml(t('dashboard.emptyDesc'))}</p>
          <button type="button" class="btn btn-primary" data-action="start-scan" ${scanStatus === 'scanning' ? 'disabled' : ''}>
            ${escapeHtml(scanStatus === 'scanning' ? t('toolbar.scanning') : t('dashboard.startFirstScan'))}
          </button>
        </div>
      </div>
    `;
    bindDashboardEvents(container, callbacks);
    return;
  }

  const totals = scanReport.totals || {
    physicalBytes: 0,
    logicalBytes: 0,
    reclaimableNowBytes: 0,
    sharedHardlinkBytes: 0,
    cowEstimated: false,
    fileCount: 0
  };

  const hasSparse = totals.logicalBytes > totals.physicalBytes * 1.05;
  const catSummaryMap = new Map((scanReport.categories || []).map((c) => [c.category, c]));
  const totalPhysical = Math.max(1, totals.physicalBytes);

  const stackedSegments = CATEGORY_ORDER.map((cat) => {
    const cs = catSummaryMap.get(cat) || { physicalBytes: 0, reclaimableNowBytes: 0, itemCount: 0 };
    const pct = (cs.physicalBytes / totalPhysical) * 100;
    if (pct <= 0) return '';
    return `<div class="stacked-segment cat-${cat}" data-filter-cat="${cat}" style="width:${pct.toFixed(2)}%;background:var(--cat-color)" title="${escapeHtml(
      `${t('categories.' + cat)}: ${formatBytes(cs.reclaimableNowBytes)} / ${formatBytes(cs.physicalBytes)}`
    )}"></div>`;
  }).join('');

  const stackedLegend = CATEGORY_ORDER.map((cat) => {
    const cs = catSummaryMap.get(cat) || { physicalBytes: 0, reclaimableNowBytes: 0, itemCount: 0 };
    const pct = Math.round((cs.physicalBytes / totalPhysical) * 100);
    return `
      <button type="button" class="legend-item cat-${cat}" data-filter-cat="${cat}">
        <span class="cat-dot" style="background:var(--cat-color)"></span>
        <span>${escapeHtml(t('categories.' + cat))}</span>
        <span class="mono" style="color:var(--text-primary);font-weight:600">${escapeHtml(formatBytes(cs.reclaimableNowBytes))}</span>
        <span class="mono">(${pct}%)</span>
      </button>
    `;
  }).join('');

  const categoryCards = CATEGORY_ORDER.map((cat) => {
    const cs = catSummaryMap.get(cat) || {
      itemCount: 0,
      physicalBytes: 0,
      reclaimableNowBytes: 0,
      sharedHardlinkBytes: 0
    };
    const sharePct = Math.min(100, Math.round((cs.physicalBytes / totalPhysical) * 100));
    return `
      <article class="category-card cat-${cat}" data-filter-cat="${cat}">
        <div class="category-card-head">
          <div class="category-icon-box" aria-hidden="true">${CATEGORY_ICONS[cat] || ''}</div>
          <div class="category-card-title-wrap">
            <h3 class="category-card-title">${escapeHtml(t('categories.' + cat))}</h3>
            <p class="category-card-desc">${escapeHtml(t('categories.' + cat + 'Desc'))}</p>
          </div>
          <div class="category-card-size">
            <div class="category-size-main mono">${escapeHtml(formatBytes(cs.reclaimableNowBytes))}</div>
            <div class="category-size-sub">${escapeHtml(t('dashboard.reclaimableNow'))}</div>
          </div>
        </div>
        <div class="category-card-bar">
          <div class="category-card-bar-fill" style="width:${sharePct}%"></div>
        </div>
        <div class="category-card-foot">
          <span>
            ${escapeHtml(t('dashboard.itemsCount', { count: cs.itemCount }))}
            · ${escapeHtml(t('dashboard.physicalOnDisk'))}: <strong class="mono">${escapeHtml(formatBytes(cs.physicalBytes))}</strong>
            ${
              cs.sharedHardlinkBytes > 0
                ? ` · ${escapeHtml(t('list.sharedSub', { size: formatBytes(cs.sharedHardlinkBytes) }))}`
                : ''
            }
          </span>
          <button type="button" class="btn btn-ghost btn-xs" data-drill-cat="${cat}">${escapeHtml(t('dashboard.viewTreemap'))}</button>
        </div>
      </article>
    `;
  }).join('');

  const topHogs = [...(scanReport.items || [])]
    .sort((a, b) => {
      const diff = (b.size?.reclaimableNowBytes || 0) - (a.size?.reclaimableNowBytes || 0);
      return diff !== 0 ? diff : (b.size?.physicalBytes || 0) - (a.size?.physicalBytes || 0);
    })
    .slice(0, 6);

  const hogsHtml = topHogs
    .map((item) => {
      const blocked = isItemBlocked(item);
      const checked = selectedIds.has(item.id);
      const status = item.safety?.status || 'allow';
      const primarySize =
        item.size?.reclaimableNowBytes > 0
          ? formatBytes(item.size.reclaimableNowBytes)
          : formatBytes(item.size?.physicalBytes || 0);
      const isNonDirect = (item.size?.reclaimableNowBytes || 0) === 0;

      return `
        <div class="hog-row ${checked ? 'is-selected' : ''}">
          <input
            type="checkbox"
            class="checkbox"
            data-toggle-item="${escapeHtml(item.id)}"
            ${checked ? 'checked' : ''}
            ${blocked ? 'disabled' : ''}
            aria-label="${escapeHtml(item.name)}"
          />
          <div class="hog-main">
            <div class="hog-title-line">
              <span class="cat-dot cat-${escapeHtml(item.category)}" style="background:var(--cat-color)"></span>
              <span class="hog-name">${escapeHtml(item.name)}</span>
              ${(item.tags || []).includes('mcp') ? `<span class="chip chip-mcp">MCP</span>` : ''}
            </div>
            <div class="hog-path mono" title="${escapeHtml(item.path)}">${escapeHtml(middleEllipsis(item.displayPath || item.path, 66))}</div>
          </div>
          <span class="chip risk-${escapeHtml(item.riskTier)}">${escapeHtml(riskShortLabel(item.riskTier))}</span>
          <button type="button" class="safety-chip safety-${escapeHtml(status)}" data-safety-popover="${escapeHtml(item.id)}">
            ${escapeHtml(t('safety.' + status))}
          </button>
          <div class="hog-size mono">
            <div>${escapeHtml(primarySize)}</div>
            ${
              isNonDirect
                ? `<div class="size-secondary">${escapeHtml(t('list.advisorySub'))}</div>`
                : item.size?.sharedHardlinkBytes > 0
                ? `<div class="size-secondary">${escapeHtml(t('list.sharedSub', { size: formatBytes(item.size.sharedHardlinkBytes) }))}</div>`
                : ''
            }
          </div>
        </div>
      `;
    })
    .join('');

  container.innerHTML = `
    <div class="view-container">
      ${renderAdvisories(state)}

      <!-- Hero Summary Card -->
      <section class="hero-card">
        <div class="hero-top">
          <div>
            <div class="hero-kicker">
              <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M8 2l1.8 3.8L14 6.4l-3 2.9.7 4.2L8 11.5 4.3 13.5l.7-4.2-3-2.9 4.2-.6L8 2z" />
              </svg>
              <span>${escapeHtml(t('dashboard.heroKicker'))}</span>
            </div>
            <div class="hero-value-row">
              <div class="hero-value">${escapeHtml(formatBytes(totals.reclaimableNowBytes, 2))}</div>
              <div class="hero-sub-badges">
                ${
                  totals.cowEstimated
                    ? `<span class="chip chip-cow" title="${escapeHtml(t('dashboard.cowTooltip'))}">${escapeHtml(t('dashboard.cowEstimated'))}</span>`
                    : ''
                }
                ${
                  hasSparse
                    ? `<span class="chip chip-info" title="${escapeHtml(t('dashboard.sparseNote'))}">${escapeHtml(t('dashboard.sparseNote'))}</span>`
                    : ''
                }
              </div>
            </div>
          </div>

          <div class="hero-actions">
            <button type="button" class="btn btn-secondary" data-action="select-safe">${escapeHtml(t('selection.selectSafeT1'))}</button>
            <button type="button" class="btn btn-primary" data-action="open-preview" ${selectedIds.size === 0 ? 'disabled' : ''}>
              ${escapeHtml(t('selection.previewCleanup'))}
            </button>
          </div>
        </div>

        <div class="hero-metrics-strip">
          <div class="metric-mini">
            <span class="metric-mini-label">${escapeHtml(t('dashboard.sharedHardlink'))}</span>
            <span class="metric-mini-value mono">${escapeHtml(formatBytes(totals.sharedHardlinkBytes))}</span>
            <span class="metric-mini-hint">${escapeHtml(t('dashboard.sharedHardlinkHint'))}</span>
          </div>
          <div class="metric-mini">
            <span class="metric-mini-label">${escapeHtml(t('dashboard.physicalOnDisk'))}</span>
            <span class="metric-mini-value mono">${escapeHtml(formatBytes(totals.physicalBytes, 2))}</span>
            <span class="metric-mini-hint">st_blocks / compressed</span>
          </div>
          <div class="metric-mini" title="${escapeHtml(t('dashboard.sparseNote'))}">
            <span class="metric-mini-label">${escapeHtml(t('dashboard.logicalSize'))}</span>
            <span class="metric-mini-value mono">${escapeHtml(formatBytes(totals.logicalBytes, 2))}</span>
            <span class="metric-mini-hint">${hasSparse ? escapeHtml(t('dashboard.sparseNote')) : 'st_size'}</span>
          </div>
          <div class="metric-mini">
            <span class="metric-mini-label">${escapeHtml(t('dashboard.totalFiles'))}</span>
            <span class="metric-mini-value mono">${escapeHtml(formatCount(totals.fileCount))}</span>
            <span class="metric-mini-hint">${escapeHtml(t('dashboard.itemsCount', { count: (scanReport.items || []).length }))}</span>
          </div>
        </div>

        <div class="stacked-bar-wrap">
          <div class="stacked-bar" role="img" aria-label="${escapeHtml(t('dashboard.categoryShare'))}">
            ${stackedSegments}
          </div>
          <div class="stacked-legend">${stackedLegend}</div>
        </div>
      </section>

      <!-- 4 Category Summary Cards -->
      <section class="category-grid" aria-label="${escapeHtml(t('dashboard.categoryShare'))}">
        ${categoryCards}
      </section>

      <!-- Top Space Hogs Mini-List -->
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">${escapeHtml(t('dashboard.topSpaceHogs'))}</h2>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" data-action="view-all-list">
            ${escapeHtml(t('dashboard.seeAll', { count: (scanReport.items || []).length }))}
          </button>
        </div>
        <div class="hogs-list">
          ${hogsHtml}
        </div>
      </section>
    </div>
  `;

  bindDashboardEvents(container, callbacks);
}

function bindDashboardEvents(container, callbacks) {
  container.onclick = (e) => {
    const dismissBtn = e.target.closest('[data-dismiss-banner]');
    if (dismissBtn) {
      const id = dismissBtn.getAttribute('data-dismiss-banner');
      const next = new Set(getState().dismissedBanners);
      next.add(id);
      setState({ dismissedBanners: next }, 'banner');
      return;
    }

    const safetyBtn = e.target.closest('[data-safety-popover]');
    if (safetyBtn) {
      e.stopPropagation();
      callbacks.showSafetyPopover(safetyBtn.getAttribute('data-safety-popover'), safetyBtn);
      return;
    }

    const drillBtn = e.target.closest('[data-drill-cat]');
    if (drillBtn) {
      e.stopPropagation();
      const cat = drillBtn.getAttribute('data-drill-cat');
      callbacks.openTreemapCategory(cat);
      return;
    }

    const actionEl = e.target.closest('[data-action]');
    if (actionEl) {
      const action = actionEl.getAttribute('data-action');
      if (action === 'start-scan') callbacks.runScan();
      else if (action === 'select-safe') callbacks.selectSafeT1();
      else if (action === 'open-preview') callbacks.openPreview();
      else if (action === 'open-fda') callbacks.openFdaSettings();
      else if (action === 'open-settings') callbacks.navigate('settings');
      else if (action === 'view-all-list') callbacks.openListWithCategory('all');
      return;
    }

    const filterCatEl = e.target.closest('[data-filter-cat]');
    if (filterCatEl && !e.target.closest('button[data-drill-cat]')) {
      callbacks.openListWithCategory(filterCatEl.getAttribute('data-filter-cat'));
    }
  };

  container.onchange = (e) => {
    const cb = e.target.closest('input[data-toggle-item]');
    if (cb) {
      toggleItemSelection(cb.getAttribute('data-toggle-item'));
    }
  };
}
