// Interactive 2-Ring SVG Sunburst Visualization (Inner: Categories, Outer: Items)
// Pure vanilla ES module, zero external dependencies, strict CSP compliant.
import { t, formatSafetyReason } from '../i18n.js';
import { escapeHtml, formatBytes, splitFormattedBytes } from '../format.js';
import { renderIcon, getCategoryIcon, getItemToolIcon, getItemToolMeta } from '../icons.js';
import { CATEGORY_ORDER, isItemBlocked } from '../state.js';

const TWO_PI = Math.PI * 2;
const START_OFFSET = -Math.PI / 2; // 12 o'clock

// Harmonious tonal shades for outer item slices within each category
const SUNBURST_PALETTE = {
  dark: {
    agentData: {
      gradFrom: '#a78bfa',
      gradTo: '#6d4aff',
      shades: ['#9575ff', '#7e5bef', '#6e49e0', '#b197fc', '#5d3fd3'],
      blocked: '#3f3860'
    },
    projectBuilds: {
      gradFrom: '#38bdf8',
      gradTo: '#0284c7',
      shades: ['#29b6f6', '#0ea5e9', '#0284c7', '#5cc8ff', '#0369a1'],
      blocked: '#254254'
    },
    toolCaches: {
      gradFrom: '#34d399',
      gradTo: '#059669',
      shades: ['#2dd4a0', '#10b981', '#059669', '#5ce1b8', '#047857'],
      blocked: '#20453b'
    },
    modelsDocker: {
      gradFrom: '#fb923c',
      gradTo: '#ea580c',
      shades: ['#fb923c', '#f97316', '#ea580c', '#fdba74', '#c2410c'],
      blocked: '#543524'
    }
  },
  light: {
    agentData: {
      gradFrom: '#8b5cf6',
      gradTo: '#6d28d9',
      shades: ['#8b5cf6', '#7c3aed', '#6d28d9', '#a78bfa', '#5b21b6'],
      blocked: '#aba2c9'
    },
    projectBuilds: {
      gradFrom: '#0ea5e9',
      gradTo: '#0369a1',
      shades: ['#0ea5e9', '#0284c7', '#0369a1', '#38bdf8', '#075985'],
      blocked: '#8fb4c9'
    },
    toolCaches: {
      gradFrom: '#10b981',
      gradTo: '#047857',
      shades: ['#10b981', '#059669', '#047857', '#34d399', '#065f46'],
      blocked: '#8ebdab'
    },
    modelsDocker: {
      gradFrom: '#f97316',
      gradTo: '#c2410c',
      shades: ['#f97316', '#ea580c', '#c2410c', '#fb923c', '#9a3412'],
      blocked: '#cf9e85'
    }
  }
};

function getItemMetric(item, metric) {
  if (metric === 'physical') {
    return item.size?.physicalBytes || 0;
  }
  return item.size?.reclaimableNowBytes || 0;
}

function polar(cx, cy, r, angleRad) {
  return {
    x: cx + r * Math.cos(angleRad),
    y: cy + r * Math.sin(angleRad)
  };
}

/**
 * Builds a clean annular SVG arc path between [rInner, rOuter] and [startAngle, endAngle].
 * Uses constant-pixel parallel spacing (`padPx`) and handles full 2π rings without SVG degeneracy.
 */
export function buildAnnularArcPath(cx, cy, rInner, rOuter, startAngle, endAngle, padPx = 1.6) {
  const span = endAngle - startAngle;
  if (!Number.isFinite(span) || span <= 0.0001 || rOuter <= rInner) return '';

  // Full 360-degree ring: split into two 180° semicircles so SVG arc endpoints never coincide
  if (span >= TWO_PI - 0.0005) {
    const mid = startAngle + Math.PI;
    const o1 = polar(cx, cy, rOuter, startAngle);
    const o2 = polar(cx, cy, rOuter, mid);
    const i1 = polar(cx, cy, rInner, startAngle);
    const i2 = polar(cx, cy, rInner, mid);
    return [
      `M ${o1.x.toFixed(2)} ${o1.y.toFixed(2)}`,
      `A ${rOuter.toFixed(2)} ${rOuter.toFixed(2)} 0 1 1 ${o2.x.toFixed(2)} ${o2.y.toFixed(2)}`,
      `A ${rOuter.toFixed(2)} ${rOuter.toFixed(2)} 0 1 1 ${o1.x.toFixed(2)} ${o1.y.toFixed(2)}`,
      `M ${i1.x.toFixed(2)} ${i1.y.toFixed(2)}`,
      `A ${rInner.toFixed(2)} ${rInner.toFixed(2)} 0 1 0 ${i2.x.toFixed(2)} ${i2.y.toFixed(2)}`,
      `A ${rInner.toFixed(2)} ${rInner.toFixed(2)} 0 1 0 ${i1.x.toFixed(2)} ${i1.y.toFixed(2)}`,
      'Z'
    ].join(' ');
  }

  // Parallel pixel gap across inner & outer radii (clamped so thin slices stay visible)
  const padOut = Math.min(span * 0.2, padPx / Math.max(1, rOuter));
  const padIn = Math.min(span * 0.2, padPx / Math.max(1, rInner));

  const a0Out = startAngle + padOut * 0.5;
  const a1Out = endAngle - padOut * 0.5;
  const a0In = startAngle + padIn * 0.5;
  const a1In = endAngle - padIn * 0.5;

  const p1 = polar(cx, cy, rOuter, a0Out);
  const p2 = polar(cx, cy, rOuter, a1Out);
  const p3 = polar(cx, cy, rInner, a1In);
  const p4 = polar(cx, cy, rInner, a0In);

  const largeArc = a1Out - a0Out > Math.PI ? 1 : 0;

  return [
    `M ${p1.x.toFixed(2)} ${p1.y.toFixed(2)}`,
    `A ${rOuter.toFixed(2)} ${rOuter.toFixed(2)} 0 ${largeArc} 1 ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`,
    `L ${p3.x.toFixed(2)} ${p3.y.toFixed(2)}`,
    `A ${rInner.toFixed(2)} ${rInner.toFixed(2)} 0 ${largeArc} 0 ${p4.x.toFixed(2)} ${p4.y.toFixed(2)}`,
    'Z'
  ].join(' ');
}

/**
 * Pure radial layout calculator for 2-ring Sunburst (exported for unit verification).
 * Guarantees sum(innerArcs spans) === 2π and sum(outerArcs spans) === 2π when non-empty.
 */
export function computeSunburstLayout(items, { metric = 'reclaimable', drillCategory = null } = {}) {
  const list = Array.isArray(items) ? items : [];
  const scoped = drillCategory ? list.filter((i) => i.category === drillCategory) : list;

  const positive = [];
  let hiddenZeroCount = 0;
  for (const item of scoped) {
    const val = getItemMetric(item, metric);
    if (val > 0) {
      positive.push({ item, value: val });
    } else if ((item.size?.physicalBytes || 0) > 0) {
      hiddenZeroCount += 1;
    }
  }

  const totalValue = positive.reduce((acc, n) => acc + n.value, 0);
  if (totalValue <= 0 || positive.length === 0) {
    return { totalValue: 0, innerArcs: [], outerArcs: [], topSlices: [], hiddenZeroCount };
  }

  const categoriesToUse = drillCategory ? [drillCategory] : CATEGORY_ORDER;
  const innerArcs = [];
  const outerArcs = [];
  let cursor = START_OFFSET;

  for (const cat of categoriesToUse) {
    const catEntries = positive
      .filter((n) => n.item.category === cat)
      .sort((a, b) => b.value - a.value);
    if (catEntries.length === 0) continue;

    const catSum = catEntries.reduce((acc, n) => acc + n.value, 0);
    const catSpan = (catSum / totalValue) * TWO_PI;
    const catStart = cursor;
    const catEnd = cursor + catSpan;
    cursor = catEnd;

    innerArcs.push({
      cat,
      value: catSum,
      pct: (catSum / totalValue) * 100,
      itemCount: catEntries.length,
      startAngle: catStart,
      endAngle: catEnd
    });

    let itemCursor = catStart;
    catEntries.forEach((entry, rank) => {
      const itemSpan = (entry.value / catSum) * catSpan;
      const itemStart = itemCursor;
      const itemEnd = rank === catEntries.length - 1 ? catEnd : itemCursor + itemSpan;
      itemCursor = itemEnd;

      outerArcs.push({
        item: entry.item,
        cat,
        rank,
        value: entry.value,
        pct: (entry.value / totalValue) * 100,
        startAngle: itemStart,
        endAngle: itemEnd
      });
    });
  }

  // Clamp last inner arc endAngle exactly to START_OFFSET + TWO_PI to eliminate float drift
  if (innerArcs.length > 0) {
    const exactEnd = START_OFFSET + TWO_PI;
    innerArcs[innerArcs.length - 1].endAngle = exactEnd;
    if (outerArcs.length > 0) {
      outerArcs[outerArcs.length - 1].endAngle = exactEnd;
    }
  }

  const topSlices = [...outerArcs].sort((a, b) => b.value - a.value);

  return {
    totalValue,
    innerArcs,
    outerArcs,
    topSlices,
    hiddenZeroCount
  };
}

/**
 * Renders the 2-Ring Interactive SVG Sunburst + Synced Top Slices Side Legend inside `stageEl`.
 */
export function renderSunburstStage(stageEl, state, handlers) {
  const { scanReport, treemap, selectedIds, resolvedTheme } = state;
  const items = scanReport?.items || [];
  const metric = treemap.metric || 'reclaimable';
  const drillCat = treemap.drillCategory || null;
  const palette = SUNBURST_PALETTE[resolvedTheme === 'light' ? 'light' : 'dark'];

  const layout = computeSunburstLayout(items, { metric, drillCategory: drillCat });

  if (layout.totalValue <= 0 || layout.outerArcs.length === 0) {
    stageEl.innerHTML = `
      <div class="empty-state empty-state-stage">
        <h3 class="empty-title">${escapeHtml(t('treemap.emptyTitle'))}</h3>
        <p class="empty-desc">${escapeHtml(t('treemap.emptyDesc'))}</p>
      </div>
    `;
    return;
  }

  const size = 440;
  const cx = 220;
  const cy = 220;
  const rInner0 = 84;
  const rInner1 = 132;
  const rOuter0 = 138;
  const rOuter1 = 200;
  const rOuterSelected = 207;

  const defsSvg = `
    <defs>
      <pattern id="sb-blocked-hatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <line x1="0" y1="0" x2="0" y2="7" stroke="rgba(255,255,255,0.26)" stroke-width="1.8" />
      </pattern>
      ${CATEGORY_ORDER.map((cat) => {
        const p = palette[cat] || palette.agentData;
        return `
          <linearGradient id="sb-grad-${cat}" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stop-color="${p.gradFrom}" />
            <stop offset="100%" stop-color="${p.gradTo}" />
          </linearGradient>
        `;
      }).join('')}
    </defs>
  `;

  // Inner Ring (Categories)
  const innerSvg = layout.innerArcs
    .map((arc, idx) => {
      const d = buildAnnularArcPath(cx, cy, rInner0, rInner1, arc.startAngle, arc.endAngle, 2.0);
      const split = splitFormattedBytes(arc.value, 2);
      const catLabel = t(`categories.${arc.cat}`);
      const pctStr = arc.pct >= 1 ? Math.round(arc.pct) : arc.pct.toFixed(1);
      const targetDrill = drillCat === arc.cat ? 'root' : arc.cat;

      return `
        <path
          class="sb-arc sb-inner-arc cat-${escapeHtml(arc.cat)}"
          d="${d}"
          fill="url(#sb-grad-${escapeHtml(arc.cat)})"
          tabindex="0"
          role="button"
          aria-label="${escapeHtml(`${catLabel}: ${split.value} ${split.unit} (${pctStr}%)`)}"
          data-sb-kind="category"
          data-sb-cat="${escapeHtml(arc.cat)}"
          data-drill-target="${escapeHtml(targetDrill)}"
          data-hub-name="${escapeHtml(catLabel)}"
          data-hub-val="${escapeHtml(split.value)}"
          data-hub-unit="${escapeHtml(split.unit)}"
          data-hub-sub="${escapeHtml(`${pctStr}% · ${t('dashboard.itemsCount', { count: arc.itemCount })}`)}"
          style="animation-delay:${idx * 55}ms"
        />
      `;
    })
    .join('');

  // Outer Ring (Items) — map each item to its exact swatch color for the synced side legend
  const sliceColorById = new Map();
  const outerSvg = layout.outerArcs
    .map((arc, idx) => {
      const item = arc.item;
      const blocked = isItemBlocked(item);
      const selected = selectedIds.has(item.id);
      const p = palette[arc.cat] || palette.agentData;
      const color = blocked ? p.blocked : p.shades[arc.rank % p.shades.length];
      sliceColorById.set(item.id, color);

      const outerR = selected ? rOuterSelected : rOuter1;
      const d = buildAnnularArcPath(cx, cy, rOuter0, outerR, arc.startAngle, arc.endAngle, 1.5);
      const split = splitFormattedBytes(arc.value, 2);
      const pctStr = arc.pct >= 1 ? arc.pct.toFixed(1).replace(/\.0$/, '') : '<1';

      return `
        <g
          class="sb-outer-group ${blocked ? 'is-blocked' : ''} ${selected ? 'is-selected' : ''}"
          data-sb-kind="item"
          data-sb-cat="${escapeHtml(arc.cat)}"
          data-item-id="${escapeHtml(item.id)}"
          data-hub-name="${escapeHtml(item.name)}"
          data-hub-val="${escapeHtml(split.value)}"
          data-hub-unit="${escapeHtml(split.unit)}"
          data-hub-sub="${escapeHtml(`${pctStr}% · ${t('categories.' + arc.cat)}`)}"
        >
          <path
            class="sb-arc sb-outer-arc cat-${escapeHtml(arc.cat)}"
            d="${d}"
            fill="${color}"
            tabindex="0"
            role="button"
            aria-label="${escapeHtml(`${item.name}: ${split.value} ${split.unit}`)}"
            style="animation-delay:${90 + Math.min(idx, 10) * 28}ms"
          />
          ${
            blocked
              ? `<path d="${d}" fill="url(#sb-blocked-hatch)" pointer-events="none" />`
              : ''
          }
        </g>
      `;
    })
    .join('');

  const totalSplit = splitFormattedBytes(layout.totalValue, 2);
  const defaultTitle = drillCat ? t(`categories.${drillCat}`) : t('treemap.sunburstAllTotal');
  const defaultSub = t('dashboard.itemsCount', { count: layout.outerArcs.length });
  const defaultIconHtml = drillCat
    ? `<span class="sb-hub-cat-icon cat-${escapeHtml(drillCat)}">${getCategoryIcon(drillCat, '', 16)}</span>`
    : `<span class="sb-hub-cat-icon">${renderIcon('sunburst', '', 16)}</span>`;

  // Synced Top Slices Side Panel (up to 12 slices)
  const visibleLegendSlices = layout.topSlices.slice(0, 12);
  const legendRowsHtml = visibleLegendSlices
    .map((arc) => {
      const item = arc.item;
      const blocked = isItemBlocked(item);
      const selected = selectedIds.has(item.id);
      const swatch = sliceColorById.get(item.id) || 'var(--accent)';
      const pctStr = arc.pct >= 1 ? `${arc.pct.toFixed(1).replace(/\.0$/, '')}%` : '<1%';
      const split = splitFormattedBytes(arc.value, 2);

      return `
        <div
          class="sb-legend-row cat-${escapeHtml(arc.cat)} ${selected ? 'is-selected' : ''} ${blocked ? 'is-blocked' : ''}"
          data-sb-legend-item="${escapeHtml(item.id)}"
          data-sb-cat="${escapeHtml(arc.cat)}"
          data-hub-name="${escapeHtml(item.name)}"
          data-hub-val="${escapeHtml(split.value)}"
          data-hub-unit="${escapeHtml(split.unit)}"
          data-hub-sub="${escapeHtml(`${pctStr} · ${t('categories.' + arc.cat)}`)}"
        >
          <span class="sb-legend-swatch" style="background:${swatch}" aria-hidden="true"></span>
          ${getItemToolIcon(item, 'tool-badge-sm')}
          <div class="sb-legend-main">
            <span class="sb-legend-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>
            <span class="sb-legend-meta tabular">
              <span>${escapeHtml(pctStr)}</span>
              ${selected ? `<span class="sb-legend-sel-dot">· ${escapeHtml(t('treemap.sunburstSelectedBadge'))}</span>` : ''}
              ${blocked ? `<span class="sb-legend-lock">${renderIcon('lock', '', 10)}</span>` : ''}
            </span>
          </div>
          <span class="sb-legend-size mono tabular">${escapeHtml(formatBytes(arc.value, 1))}</span>
          <button
            type="button"
            class="btn-icon-only sb-legend-inspect"
            data-inspect-item="${escapeHtml(item.id)}"
            title="${escapeHtml(t('treemap.sunburstInspect'))}"
            aria-label="${escapeHtml(t('treemap.sunburstInspect'))}"
          >${renderIcon('eye', '', 13)}</button>
        </div>
      `;
    })
    .join('');

  stageEl.innerHTML = `
    <div class="sunburst-studio">
      <div class="sunburst-canvas-wrap">
        <svg
          class="sunburst-svg"
          id="sunburst-svg"
          viewBox="0 0 ${size} ${size}"
          role="img"
          aria-label="${escapeHtml(t('treemap.modeSunburst'))}"
        >
          ${defsSvg}
          <circle class="sb-ring-guide" cx="${cx}" cy="${cy}" r="${rInner0 - 3}" fill="none" />
          <g class="sb-inner-ring">${innerSvg}</g>
          <g class="sb-outer-ring">${outerSvg}</g>
        </svg>

        <div
          class="sunburst-hub"
          id="sunburst-hub"
          data-default-title="${escapeHtml(defaultTitle)}"
          data-default-val="${escapeHtml(totalSplit.value)}"
          data-default-unit="${escapeHtml(totalSplit.unit)}"
          data-default-sub="${escapeHtml(defaultSub)}"
        >
          <div class="sb-hub-icon" id="sb-hub-icon">${defaultIconHtml}</div>
          <div class="sb-hub-title" id="sb-hub-title">${escapeHtml(defaultTitle)}</div>
          <div class="sb-hub-value tabular" id="sb-hub-value">
            <span class="sb-hub-num">${escapeHtml(totalSplit.value)}</span><span class="sb-hub-unit">${escapeHtml(totalSplit.unit)}</span>
          </div>
          <div class="sb-hub-sub tabular" id="sb-hub-sub">${escapeHtml(defaultSub)}</div>
          ${
            drillCat
              ? `<button type="button" class="sb-hub-back" data-crumb="root">${escapeHtml(t('treemap.sunburstBackRoot'))}</button>`
              : ''
          }
        </div>
      </div>

      <aside class="sunburst-legend-card" aria-label="${escapeHtml(t('treemap.sunburstTopSlices'))}">
        <div class="sb-legend-head">
          <span class="sb-legend-title">${escapeHtml(t('treemap.sunburstTopSlices'))}</span>
          <span class="chip chip-neutral tabular">${escapeHtml(t('dashboard.itemsCount', { count: layout.outerArcs.length }))}</span>
        </div>
        <div class="sb-legend-list" id="sb-legend-list">
          ${legendRowsHtml}
        </div>
      </aside>
    </div>
  `;

  // Bind synchronized hover between SVG Sunburst arcs, Center Hub, Floating Tooltip, and Side Legend
  const svgEl = stageEl.querySelector('#sunburst-svg');
  const hubEl = stageEl.querySelector('#sunburst-hub');
  const hubIcon = stageEl.querySelector('#sb-hub-icon');
  const hubTitle = stageEl.querySelector('#sb-hub-title');
  const hubVal = stageEl.querySelector('#sb-hub-value');
  const hubSub = stageEl.querySelector('#sb-hub-sub');
  const itemMap = new Map(items.map((i) => [i.id, i]));

  const updateHub = ({ iconHtml, name, val, unit, sub }) => {
    if (hubIcon) hubIcon.innerHTML = iconHtml;
    if (hubTitle) hubTitle.textContent = name;
    if (hubVal) {
      hubVal.innerHTML = `<span class="sb-hub-num">${escapeHtml(val)}</span><span class="sb-hub-unit">${escapeHtml(unit)}</span>`;
    }
    if (hubSub) hubSub.textContent = sub;
  };

  const resetHubAndHover = () => {
    svgEl?.classList.remove('has-hover');
    stageEl.querySelectorAll('.is-hovered').forEach((el) => el.classList.remove('is-hovered'));
    if (hubEl) {
      updateHub({
        iconHtml: defaultIconHtml,
        name: hubEl.getAttribute('data-default-title') || '',
        val: hubEl.getAttribute('data-default-val') || '0',
        unit: hubEl.getAttribute('data-default-unit') || 'B',
        sub: hubEl.getAttribute('data-default-sub') || ''
      });
    }
    handlers?.hideTooltip?.();
  };

  const highlightCategory = (el) => {
    const cat = el.getAttribute('data-sb-cat');
    svgEl?.classList.add('has-hover');
    stageEl.querySelectorAll('.is-hovered').forEach((n) => n.classList.remove('is-hovered'));
    stageEl.querySelectorAll(`[data-sb-cat="${cat}"]`).forEach((n) => n.classList.add('is-hovered'));
    updateHub({
      iconHtml: `<span class="sb-hub-cat-icon cat-${escapeHtml(cat)}">${getCategoryIcon(cat, '', 16)}</span>`,
      name: el.getAttribute('data-hub-name') || '',
      val: el.getAttribute('data-hub-val') || '0',
      unit: el.getAttribute('data-hub-unit') || 'B',
      sub: el.getAttribute('data-hub-sub') || ''
    });
  };

  const highlightItem = (el, itemId) => {
    const item = itemMap.get(itemId);
    svgEl?.classList.add('has-hover');
    stageEl.querySelectorAll('.is-hovered').forEach((n) => n.classList.remove('is-hovered'));
    stageEl.querySelectorAll(`[data-item-id="${itemId}"], [data-sb-legend-item="${itemId}"]`).forEach((n) => {
      n.classList.add('is-hovered');
    });
    const cat = el.getAttribute('data-sb-cat') || item?.category || 'agentData';
    const parentArc = stageEl.querySelector(`.sb-inner-arc[data-sb-cat="${cat}"]`);
    parentArc?.classList.add('is-hovered');

    const meta = item ? getItemToolMeta(item) : null;
    const iconHtml = item
      ? getItemToolIcon(item, 'tool-badge-sm')
      : `<span class="sb-hub-cat-icon">${renderIcon('box', '', 15)}</span>`;
    updateHub({
      iconHtml,
      name: el.getAttribute('data-hub-name') || meta?.label || '',
      val: el.getAttribute('data-hub-val') || '0',
      unit: el.getAttribute('data-hub-unit') || 'B',
      sub: el.getAttribute('data-hub-sub') || ''
    });
  };

  stageEl.querySelectorAll('.sb-inner-arc').forEach((arcEl) => {
    arcEl.addEventListener('mouseenter', () => {
      handlers?.hideTooltip?.();
      highlightCategory(arcEl);
    });
    arcEl.addEventListener('focus', () => highlightCategory(arcEl));
    arcEl.addEventListener('mouseleave', resetHubAndHover);
    arcEl.addEventListener('blur', resetHubAndHover);
    arcEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        arcEl.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      }
    });
  });

  stageEl.querySelectorAll('.sb-outer-group[data-item-id]').forEach((grpEl) => {
    const itemId = grpEl.getAttribute('data-item-id');
    grpEl.addEventListener('mouseenter', (e) => {
      highlightItem(grpEl, itemId);
      const item = itemMap.get(itemId);
      if (item) handlers?.showTooltip?.(item, e.clientX, e.clientY);
    });
    grpEl.addEventListener('mousemove', (e) => {
      const item = itemMap.get(itemId);
      if (item) handlers?.showTooltip?.(item, e.clientX, e.clientY);
    });
    grpEl.addEventListener('focusin', () => highlightItem(grpEl, itemId));
    grpEl.addEventListener('mouseleave', resetHubAndHover);
    grpEl.addEventListener('focusout', resetHubAndHover);
    grpEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        grpEl.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      }
    });
  });

  stageEl.querySelectorAll('.sb-legend-row[data-sb-legend-item]').forEach((rowEl) => {
    const itemId = rowEl.getAttribute('data-sb-legend-item');
    rowEl.addEventListener('mouseenter', () => highlightItem(rowEl, itemId));
    rowEl.addEventListener('mouseleave', resetHubAndHover);
  });

  // Expose helper to show blocked toast if needed by parent click handler
  stageEl.dataset.sunburstReady = '1';
}

export function getBlockedReasonText(item) {
  return item?.safety?.reasons?.[0]
    ? formatSafetyReason(item.safety.reasons[0]).message
    : t('safety.blockedHint');
}
