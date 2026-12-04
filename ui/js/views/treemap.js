// Interactive Squarified SVG Treemap (Bruls-Huizing-van Wijk algorithm) in pure vanilla JS.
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
  isItemBlocked,
  toggleItemSelection
} from '../state.js';

const CATEGORY_COLORS = {
  dark: {
    agentData: { fill: '#6d4aff', header: '#5333d9', muted: '#43337a' },
    projectBuilds: { fill: '#0284c7', header: '#0369a1', muted: '#1e4b66' },
    toolCaches: { fill: '#059669', header: '#047857', muted: '#1c4d3e' },
    modelsDocker: { fill: '#ea580c', header: '#c2410c', muted: '#6b3419' }
  },
  light: {
    agentData: { fill: '#7c3aed', header: '#6d28d9', muted: '#9d84d6' },
    projectBuilds: { fill: '#0284c7', header: '#0369a1', muted: '#5fa4cc' },
    toolCaches: { fill: '#059669', header: '#047857', muted: '#5da98e' },
    modelsDocker: { fill: '#ea580c', header: '#c2410c', muted: '#d4875d' }
  }
};

let activeResizeObserver = null;

/**
 * Computes worst aspect ratio for a candidate row of scaled areas along side `w`.
 */
function worstAspectRatio(row, sideLen) {
  if (row.length === 0 || sideLen <= 0) return Infinity;
  let sum = 0;
  let minA = Infinity;
  let maxA = 0;
  for (const n of row) {
    sum += n._area;
    if (n._area < minA) minA = n._area;
    if (n._area > maxA) maxA = n._area;
  }
  if (minA <= 0 || sum <= 0) return Infinity;
  const s2 = sum * sum;
  const w2 = sideLen * sideLen;
  return Math.max((w2 * maxA) / s2, s2 / (w2 * minA));
}

/**
 * Pure squarified treemap layout returning positioned rectangles:
 * [{ ...node, x, y, w, h }]
 */
export function squarify(rawNodes, rect) {
  const { x: rx, y: ry, w: rw, h: rh } = rect;
  if (rw <= 1 || rh <= 1) return [];

  const valid = rawNodes
    .filter((n) => n && Number(n.value) > 0)
    .sort((a, b) => b.value - a.value);
  if (valid.length === 0) return [];

  const totalValue = valid.reduce((acc, n) => acc + n.value, 0);
  const totalArea = rw * rh;
  const nodes = valid.map((n) => ({
    ...n,
    _area: (n.value / totalValue) * totalArea
  }));

  const results = [];
  let cur = { x: rx, y: ry, w: rw, h: rh };
  let row = [];

  function layoutRow(items) {
    const rowArea = items.reduce((acc, n) => acc + n._area, 0);
    if (rowArea <= 0 || cur.w <= 0 || cur.h <= 0) return;

    if (cur.w >= cur.h) {
      // Lay out a vertical strip on the left edge
      const stripW = Math.min(cur.w, rowArea / cur.h);
      let cy = cur.y;
      for (const n of items) {
        const ih = stripW > 0 ? n._area / stripW : 0;
        results.push({ ...n, x: cur.x, y: cy, w: stripW, h: ih });
        cy += ih;
      }
      cur = { x: cur.x + stripW, y: cur.y, w: Math.max(0, cur.w - stripW), h: cur.h };
    } else {
      // Lay out a horizontal strip along the top edge
      const stripH = Math.min(cur.h, rowArea / cur.w);
      let cx = cur.x;
      for (const n of items) {
        const iw = stripH > 0 ? n._area / stripH : 0;
        results.push({ ...n, x: cx, y: cur.y, w: iw, h: stripH });
        cx += iw;
      }
      cur = { x: cur.x, y: cur.y + stripH, w: cur.w, h: Math.max(0, cur.h - stripH) };
    }
  }

  for (const node of nodes) {
    const shortSide = Math.min(cur.w, cur.h);
    if (row.length === 0) {
      row.push(node);
      continue;
    }
    const currentWorst = worstAspectRatio(row, shortSide);
    const nextWorst = worstAspectRatio([...row, node], shortSide);
    if (nextWorst <= currentWorst) {
      row.push(node);
    } else {
      layoutRow(row);
      row = [node];
    }
  }
  if (row.length > 0) {
    layoutRow(row);
  }
  return results;
}

function getItemMetric(item, metric) {
  if (metric === 'physical') {
    return item.size?.physicalBytes || 0;
  }
  return item.size?.reclaimableNowBytes || 0;
}

function hideTooltip() {
  const tt = document.getElementById('treemap-tooltip');
  if (tt) tt.classList.add('hidden');
}

function positionTooltip(tt, clientX, clientY) {
  const pad = 14;
  const rect = tt.getBoundingClientRect();
  let left = clientX + pad;
  let top = clientY + pad;
  if (left + rect.width > window.innerWidth - 12) {
    left = Math.max(12, clientX - rect.width - pad);
  }
  if (top + rect.height > window.innerHeight - 12) {
    top = Math.max(12, clientY - rect.height - pad);
  }
  tt.style.left = `${Math.round(left)}px`;
  tt.style.top = `${Math.round(top)}px`;
}

function showTooltipForItem(item, clientX, clientY, isSelected) {
  const tt = document.getElementById('treemap-tooltip');
  if (!tt || !item) return;

  const size = item.size || {};
  const status = item.safety?.status || 'allow';
  const primaryReason = item.safety?.reasons?.[0]
    ? formatSafetyReason(item.safety.reasons[0])
    : null;
  const strat = normalizeStrategy(item.strategy);
  const isSparse = (size.logicalBytes || 0) > (size.physicalBytes || 0) * 1.05;

  tt.innerHTML = `
    <div class="tt-header">
      <div>
        <div class="tt-name">${escapeHtml(item.name)}</div>
        <div class="tt-path mono">${escapeHtml(middleEllipsis(item.displayPath || item.path, 52))}</div>
      </div>
      <span class="chip risk-${escapeHtml(item.riskTier)}">${escapeHtml(t('risk.' + (item.riskTier === 'safeRebuildable' ? 't1Short' : item.riskTier === 'cautionHistory' ? 't2Short' : 't3Short')))}</span>
    </div>
    <div class="tt-grid">
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipReclaimable'))}</span>
        <span class="tt-v mono">${escapeHtml(formatBytes(size.reclaimableNowBytes || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipPhysical'))}</span>
        <span class="tt-v mono">${escapeHtml(formatBytes(size.physicalBytes || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipLogical'))}</span>
        <span class="tt-v mono">${escapeHtml(formatBytes(size.logicalBytes || 0))}${isSparse ? ` · ${escapeHtml(t('treemap.tooltipSparse'))}` : ''}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipShared'))}</span>
        <span class="tt-v mono">${escapeHtml(formatBytes(size.sharedHardlinkBytes || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipFiles'))}</span>
        <span class="tt-v mono">${escapeHtml(formatCount(size.fileCount || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipModified'))}</span>
        <span class="tt-v">${escapeHtml(formatRelativeTime(item.lastModifiedMs))} <span style="font-weight:400;color:var(--text-muted)">(${escapeHtml(formatDateTime(item.lastModifiedMs))})</span></span>
      </div>
    </div>
    <div class="tt-footer">
      <span class="safety-chip safety-${escapeHtml(status)}" style="pointer-events:none">${escapeHtml(t('safety.' + status))}</span>
      <span class="chip chip-neutral">${escapeHtml(t('strategy.' + strat.kind))}</span>
      ${
        primaryReason
          ? `<span style="width:100%;color:var(--text-secondary)">${escapeHtml(primaryReason.message)}</span>`
          : ''
      }
      <span style="width:100%;color:var(--accent);font-weight:600">
        ${escapeHtml(isItemBlocked(item) ? t('safety.blockedHint') : isSelected ? t('treemap.tooltipSelected') : t('treemap.tooltipClickSelect'))}
      </span>
    </div>
  `;

  tt.classList.remove('hidden');
  positionTooltip(tt, clientX, clientY);
}

function tileOpacity(item) {
  if (isItemBlocked(item)) return 0.56;
  if (item.riskTier === 'safeRebuildable') return 0.94;
  if (item.riskTier === 'cautionHistory') return 0.84;
  return 0.78;
}

function renderItemTileSvg(tile, palette, selectedIds) {
  const item = tile.item;
  const blocked = isItemBlocked(item);
  const selected = selectedIds.has(item.id);
  const inset = 1.5;
  const x = tile.x + inset;
  const y = tile.y + inset;
  const w = Math.max(0, tile.w - inset * 2);
  const h = Math.max(0, tile.h - inset * 2);
  if (w < 2 || h < 2) return '';

  const fill = blocked ? palette.muted : palette.fill;
  const stroke = selected ? '#ffffff' : 'rgba(12, 15, 21, 0.35)';
  const strokeWidth = selected ? 2.4 : 1;

  const showName = w >= 66 && h >= 28;
  const showSize = w >= 66 && h >= 44;
  const maxChars = Math.max(6, Math.floor((w - 18) / 7.2));
  const labelText = item.name.length > maxChars ? `${item.name.slice(0, maxChars - 1)}…` : item.name;
  const sizeText = formatBytes(tile.value);

  return `
    <g class="tm-tile ${blocked ? 'is-blocked' : ''} ${selected ? 'is-selected' : ''}" data-item-id="${escapeHtml(item.id)}">
      <rect
        class="tm-tile-rect"
        x="${x.toFixed(1)}"
        y="${y.toFixed(1)}"
        width="${w.toFixed(1)}"
        height="${h.toFixed(1)}"
        rx="5"
        fill="${fill}"
        fill-opacity="${tileOpacity(item)}"
        stroke="${stroke}"
        stroke-width="${strokeWidth}"
      />
      ${
        blocked
          ? `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${h.toFixed(1)}" rx="5" fill="url(#tm-blocked-hatch)" pointer-events="none" />`
          : ''
      }
      ${
        selected && w >= 24 && h >= 24
          ? `<g pointer-events="none">
              <circle cx="${(x + w - 12).toFixed(1)}" cy="${(y + 12).toFixed(1)}" r="8" fill="#ffffff" />
              <polyline points="${(x + w - 15.5).toFixed(1)},${(y + 12.2).toFixed(1)} ${(x + w - 13).toFixed(1)},${(y + 14.7).toFixed(1)} ${(x + w - 8.5).toFixed(1)},${(y + 9.5).toFixed(1)}" fill="none" stroke="${palette.header}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
            </g>`
          : ''
      }
      ${
        showName
          ? `<text class="tm-label-name" x="${(x + 8).toFixed(1)}" y="${(y + 18).toFixed(1)}" font-size="${w > 160 && h > 70 ? 12.5 : 11.5}">${escapeHtml(labelText)}</text>`
          : ''
      }
      ${
        showSize
          ? `<text class="tm-label-size" x="${(x + 8).toFixed(1)}" y="${(y + 34).toFixed(1)}" font-size="11">${escapeHtml(sizeText)}</text>`
          : ''
      }
    </g>
  `;
}

function drawTreemapSvg(stageEl, state) {
  const { scanReport, treemap, selectedIds, resolvedTheme } = state;
  const width = Math.max(300, Math.floor(stageEl.clientWidth));
  const height = Math.max(320, Math.floor(stageEl.clientHeight));
  const themePalettes = CATEGORY_COLORS[resolvedTheme === 'light' ? 'light' : 'dark'];

  const items = scanReport?.items || [];
  const metric = treemap.metric;
  const drillCat = treemap.drillCategory;
  const padding = 8;

  const defs = `
    <defs>
      <pattern id="tm-blocked-hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <line x1="0" y1="0" x2="0" y2="8" stroke="rgba(255,255,255,0.22)" stroke-width="2" />
      </pattern>
    </defs>
  `;

  let bodySvg = '';

  if (drillCat) {
    const catItems = items
      .filter((i) => i.category === drillCat)
      .map((item) => ({ item, value: getItemMetric(item, metric) }))
      .filter((n) => n.value > 0);

    const tiles = squarify(catItems, {
      x: padding,
      y: padding,
      w: width - padding * 2,
      h: height - padding * 2
    });
    const palette = themePalettes[drillCat] || themePalettes.agentData;
    bodySvg = tiles.map((tile) => renderItemTileSvg(tile, palette, selectedIds)).join('');
  } else {
    // Root level: squarify categories first, then nest squarified items inside each category!
    const catNodes = CATEGORY_ORDER.map((cat) => {
      const catItems = items
        .filter((i) => i.category === cat)
        .map((item) => ({ item, value: getItemMetric(item, metric) }))
        .filter((n) => n.value > 0);
      const sum = catItems.reduce((acc, n) => acc + n.value, 0);
      return { cat, value: sum, catItems };
    }).filter((c) => c.value > 0);

    const catRects = squarify(catNodes, {
      x: padding,
      y: padding,
      w: width - padding * 2,
      h: height - padding * 2
    });

    const groupChunks = [];
    for (const cr of catRects) {
      const gx = cr.x + 3;
      const gy = cr.y + 3;
      const gw = Math.max(0, cr.w - 6);
      const gh = Math.max(0, cr.h - 6);
      if (gw < 8 || gh < 8) continue;

      const palette = themePalettes[cr.cat] || themePalettes.agentData;
      const headerH = gh >= 56 && gw >= 110 ? 24 : 0;

      const innerRect = {
        x: gx + 3,
        y: gy + headerH + 3,
        w: Math.max(0, gw - 6),
        h: Math.max(0, gh - headerH - 6)
      };

      const childTiles = squarify(cr.catItems, innerRect);
      const tilesSvg = childTiles.map((tile) => renderItemTileSvg(tile, palette, selectedIds)).join('');

      const headerTitle = `${t('categories.' + cr.cat)} · ${formatBytes(cr.value)}`;
      const maxHeaderChars = Math.max(8, Math.floor((gw - 26) / 7));
      const truncHeader =
        headerTitle.length > maxHeaderChars ? `${headerTitle.slice(0, maxHeaderChars - 1)}…` : headerTitle;

      groupChunks.push(`
        <g class="tm-group">
          <rect
            x="${gx.toFixed(1)}"
            y="${gy.toFixed(1)}"
            width="${gw.toFixed(1)}"
            height="${gh.toFixed(1)}"
            rx="8"
            fill="var(--bg-surface-elevated)"
            stroke="var(--border-default)"
            stroke-width="1"
          />
          ${
            headerH > 0
              ? `<g class="tm-group-header" data-drill-cat="${escapeHtml(cr.cat)}">
                  <rect
                    class="tm-group-bar"
                    x="${(gx + 1).toFixed(1)}"
                    y="${(gy + 1).toFixed(1)}"
                    width="${Math.max(0, gw - 2).toFixed(1)}"
                    height="${headerH}"
                    rx="7"
                    fill="${palette.header}"
                  />
                  <text class="tm-label-name" x="${(gx + 9).toFixed(1)}" y="${(gy + 16.5).toFixed(1)}" font-size="11.5">${escapeHtml(truncHeader)}</text>
                  <text class="tm-label-name" x="${(gx + gw - 14).toFixed(1)}" y="${(gy + 16.5).toFixed(1)}" font-size="13">›</text>
                </g>`
              : ''
          }
          ${tilesSvg}
        </g>
      `);
    }
    bodySvg = groupChunks.join('');
  }

  if (!bodySvg) {
    stageEl.innerHTML = `
      <div class="empty-state" style="border:none;height:100%">
        <h3 class="empty-title">${escapeHtml(t('treemap.emptyTitle'))}</h3>
        <p class="empty-desc">${escapeHtml(t('treemap.emptyDesc'))}</p>
      </div>
    `;
    return;
  }

  stageEl.innerHTML = `
    <svg class="treemap-svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${escapeHtml(t('nav.treemap'))}">
      ${defs}
      ${bodySvg}
    </svg>
  `;
}

export function cleanupTreemapObservers() {
  if (activeResizeObserver) {
    activeResizeObserver.disconnect();
    activeResizeObserver = null;
  }
  hideTooltip();
}

export function renderTreemap(container, callbacks) {
  cleanupTreemapObservers();
  const state = getState();
  const { scanReport, treemap } = state;

  if (!scanReport || !scanReport.items || scanReport.items.length === 0) {
    container.innerHTML = `
      <div class="view-container">
        <div class="empty-state">
          <div class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <rect x="3" y="4" width="18" height="16" rx="2" /><line x1="12" y1="4" x2="12" y2="20" /><line x1="12" y1="12" x2="21" y2="12" />
            </svg>
          </div>
          <h2 class="empty-title">${escapeHtml(t('treemap.emptyTitle'))}</h2>
          <p class="empty-desc">${escapeHtml(t('treemap.emptyDesc'))}</p>
          <button type="button" class="btn btn-primary" data-action="start-scan">${escapeHtml(t('toolbar.scan'))}</button>
        </div>
      </div>
    `;
    container.onclick = (e) => {
      if (e.target.closest('[data-action="start-scan"]')) callbacks.runScan();
    };
    return;
  }

  const drillCat = treemap.drillCategory;
  const metric = treemap.metric;

  container.innerHTML = `
    <div class="view-container">
      <div class="treemap-toolbar">
        <div class="breadcrumbs" aria-label="Treemap breadcrumbs">
          <button type="button" class="crumb-btn ${!drillCat ? 'active' : ''}" data-crumb="root">
            ${escapeHtml(t('treemap.allCategories'))}
          </button>
          ${
            drillCat
              ? `<span class="crumb-sep">/</span>
                 <button type="button" class="crumb-btn active" data-crumb="${escapeHtml(drillCat)}">
                   ${escapeHtml(t('categories.' + drillCat))}
                 </button>`
              : ''
          }
          <span style="font-size:11.5px;color:var(--text-muted);margin-left:8px">${escapeHtml(t('treemap.drillHint'))}</span>
        </div>

        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <div class="segmented-control" role="group">
            <button type="button" class="seg-btn ${metric === 'reclaimable' ? 'active' : ''}" data-metric="reclaimable">
              ${escapeHtml(t('treemap.metricReclaimable'))}
            </button>
            <button type="button" class="seg-btn ${metric === 'physical' ? 'active' : ''}" data-metric="physical">
              ${escapeHtml(t('treemap.metricPhysical'))}
            </button>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-action="select-cat-safe">
            ${escapeHtml(t('treemap.selectCategorySafe'))}
          </button>
        </div>
      </div>

      <div id="treemap-stage" class="treemap-stage"></div>
    </div>
  `;

  const stageEl = container.querySelector('#treemap-stage');
  drawTreemapSvg(stageEl, state);

  const itemMap = new Map((scanReport.items || []).map((i) => [i.id, i]));

  stageEl.addEventListener('mousemove', (e) => {
    const tileEl = e.target.closest('.tm-tile[data-item-id]');
    if (!tileEl) {
      hideTooltip();
      return;
    }
    const id = tileEl.getAttribute('data-item-id');
    const item = itemMap.get(id);
    if (item) {
      showTooltipForItem(item, e.clientX, e.clientY, getState().selectedIds.has(id));
    }
  });

  stageEl.addEventListener('mouseleave', () => {
    hideTooltip();
  });

  container.onclick = (e) => {
    const crumb = e.target.closest('[data-crumb]');
    if (crumb) {
      const target = crumb.getAttribute('data-crumb');
      setState(
        { treemap: { ...getState().treemap, drillCategory: target === 'root' ? null : target } },
        'treemap'
      );
      return;
    }

    const metricBtn = e.target.closest('[data-metric]');
    if (metricBtn) {
      setState(
        { treemap: { ...getState().treemap, metric: metricBtn.getAttribute('data-metric') } },
        'treemap'
      );
      return;
    }

    if (e.target.closest('[data-action="select-cat-safe"]')) {
      callbacks.selectSafeT1(getState().treemap.drillCategory);
      return;
    }

    const groupHeader = e.target.closest('.tm-group-header[data-drill-cat]');
    if (groupHeader) {
      hideTooltip();
      const cat = groupHeader.getAttribute('data-drill-cat');
      setState({ treemap: { ...getState().treemap, drillCategory: cat } }, 'treemap');
      return;
    }

    const tileEl = e.target.closest('.tm-tile[data-item-id]');
    if (tileEl) {
      const id = tileEl.getAttribute('data-item-id');
      const item = itemMap.get(id);
      if (!item) return;
      if (isItemBlocked(item)) {
        const reason = item.safety?.reasons?.[0]
          ? formatSafetyReason(item.safety.reasons[0]).message
          : t('safety.blockedHint');
        callbacks.showToast(reason, 'warn');
        return;
      }
      toggleItemSelection(id);
    }
  };

  if (typeof ResizeObserver !== 'undefined') {
    let rafId = null;
    activeResizeObserver = new ResizeObserver(() => {
      if (rafId) cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(() => {
        if (document.body.contains(stageEl)) {
          drawTreemapSvg(stageEl, getState());
        }
      });
    });
    activeResizeObserver.observe(stageEl);
  }
}
