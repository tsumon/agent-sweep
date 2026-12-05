// Visualization Studio v2: CJK-Safe Squarified SVG Treemap v2 + Interactive 2-Ring SVG Sunburst.
// Pure vanilla ES modules, zero external dependencies, strict CSP compliant.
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
import { renderIcon, getItemToolIcon, getItemToolMeta } from '../icons.js';
import {
  CATEGORY_ORDER,
  getState,
  setState,
  isItemBlocked,
  toggleItemSelection
} from '../state.js';
import { renderSunburstStage, getBlockedReasonText } from './sunburst.js';

// Refined tonal SVG linear-gradient stops per category & theme (with 3 subtle tile rank variants)
const TREEMAP_GRADIENTS = {
  dark: {
    agentData: {
      header: ['#6f4dff', '#5335cf'],
      variants: [
        ['#7a5af8', '#5234cc'],
        ['#6d4aff', '#482bb8'],
        ['#876bff', '#5b3cd9']
      ],
      blocked: ['#393354', '#29243d'],
      accent: '#a78bfa'
    },
    projectBuilds: {
      header: ['#0ea5e9', '#0369a1'],
      variants: [
        ['#0ea5e9', '#0369a1'],
        ['#0284c7', '#075985'],
        ['#26b4f5', '#0673ab']
      ],
      blocked: ['#243b4d', '#192b3a'],
      accent: '#38bdf8'
    },
    toolCaches: {
      header: ['#10b981', '#047857'],
      variants: [
        ['#10b981', '#047857'],
        ['#059669', '#065f46'],
        ['#24c995', '#078762']
      ],
      blocked: ['#1f3d35', '#152c26'],
      accent: '#34d399'
    },
    modelsDocker: {
      header: ['#f97316', '#c2410c'],
      variants: [
        ['#f97316', '#c2410c'],
        ['#ea580c', '#9a3412'],
        ['#fb8736', '#cc4a12']
      ],
      blocked: ['#4d3324', '#382419'],
      accent: '#fb923c'
    }
  },
  light: {
    agentData: {
      header: ['#7c3aed', '#5b21b6'],
      variants: [
        ['#8b5cf6', '#6d28d9'],
        ['#7c3aed', '#5b21b6'],
        ['#9970fa', '#7636e0']
      ],
      blocked: ['#978fb5', '#7e769c'],
      accent: '#7c3aed'
    },
    projectBuilds: {
      header: ['#0284c7', '#075985'],
      variants: [
        ['#0ea5e9', '#0284c7'],
        ['#0284c7', '#0369a1'],
        ['#29b6f6', '#057bb8']
      ],
      blocked: ['#7ea2b8', '#668aa0'],
      accent: '#0284c7'
    },
    toolCaches: {
      header: ['#059669', '#065f46'],
      variants: [
        ['#10b981', '#059669'],
        ['#059669', '#047857'],
        ['#22c58b', '#07825e']
      ],
      blocked: ['#7cab9a', '#639281'],
      accent: '#059669'
    },
    modelsDocker: {
      header: ['#ea580c', '#9a3412'],
      variants: [
        ['#f97316', '#ea580c'],
        ['#ea580c', '#c2410c'],
        ['#fb8a3c', '#dc510c']
      ],
      blocked: ['#bf9179', '#a67962'],
      accent: '#ea580c'
    }
  }
};

let activeResizeObserver = null;

// ============================================================================
// CJK-AWARE TEXT METRICS & SAFE TRUNCATION (Exported for unit verification)
// ============================================================================

function isWideCodePoint(cp) {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    (cp >= 0x2e80 && cp <= 0x303e) ||
    (cp >= 0x3040 && cp <= 0x33ff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0xa960 && cp <= 0xa97f) ||
    (cp >= 0xac00 && cp <= 0xd7ff) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe10 && cp <= 0xfe6f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    cp >= 0x1f300
  );
}

/**
 * Measures display width in relative character units:
 * CJK / fullwidth glyphs = 1.85 units, standard ASCII = 1.0, narrow punctuation = 0.62.
 */
export function measureVisualWidth(str) {
  if (!str) return 0;
  let units = 0;
  for (const ch of String(str)) {
    const cp = ch.codePointAt(0);
    if (isWideCodePoint(cp)) {
      units += 1.85;
    } else if (ch === 'W' || ch === 'M' || ch === '@' || ch === '%') {
      units += 1.15;
    } else if ("ilI1.:/ -|',·".includes(ch)) {
      units += 0.62;
    } else {
      units += 1.0;
    }
  }
  return units;
}

/**
 * Truncates `str` so its visual width never exceeds `maxUnits`, appending `…` cleanly.
 */
export function truncateByVisualWidth(str, maxUnits) {
  const s = String(str || '');
  if (!s || maxUnits <= 0) return '';
  if (measureVisualWidth(s) <= maxUnits) return s;

  const ellipsisUnits = 1.0;
  const budget = Math.max(1.0, maxUnits - ellipsisUnits);
  let acc = '';
  let used = 0;

  for (const ch of s) {
    const w = measureVisualWidth(ch);
    if (used + w > budget) break;
    acc += ch;
    used += w;
  }

  return acc.trimEnd() ? `${acc.trimEnd()}…` : '…';
}

function fitTextToPixels(str, availPx, fontSizePx = 12) {
  if (availPx <= 12) return '';
  // Conservative average ASCII advance (~0.60 * fontSize); CJK advances at 1.85 * 0.60 ≈ 1.11 * fontSize
  const unitPx = fontSizePx * 0.6;
  const maxUnits = availPx / unitPx;
  return truncateByVisualWidth(str, maxUnits);
}

// ============================================================================
// SQUARIFIED TREEMAP LAYOUT (Bruls-Huizing-van Wijk)
// ============================================================================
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
      const stripW = Math.min(cur.w, rowArea / cur.h);
      let cy = cur.y;
      for (const n of items) {
        const ih = stripW > 0 ? n._area / stripW : 0;
        results.push({ ...n, x: cur.x, y: cy, w: stripW, h: ih });
        cy += ih;
      }
      cur = { x: cur.x + stripW, y: cur.y, w: Math.max(0, cur.w - stripW), h: cur.h };
    } else {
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

function countHiddenZeroItems(items, drillCat, metric) {
  if (metric !== 'reclaimable') return 0;
  let count = 0;
  for (const item of items || []) {
    if (drillCat && item.category !== drillCat) continue;
    if ((item.size?.reclaimableNowBytes || 0) <= 0 && (item.size?.physicalBytes || 0) > 0) {
      count += 1;
    }
  }
  return count;
}

function riskShortLabel(riskTier) {
  if (riskTier === 'safeRebuildable') return 'T1';
  if (riskTier === 'cautionHistory') return 'T2';
  return 'T3';
}

// ============================================================================
// FLOATING TOOLTIP (Shared across Treemap & Sunburst)
// ============================================================================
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
      <div class="tt-title-wrap">
        ${getItemToolIcon(item, 'tool-badge-sm')}
        <div class="tt-title-copy">
          <div class="tt-name">${escapeHtml(item.name)}</div>
          <div class="tt-path mono">${escapeHtml(middleEllipsis(item.displayPath || item.path, 48))}</div>
        </div>
      </div>
      <span class="chip risk-${escapeHtml(item.riskTier)}">${escapeHtml(t('risk.' + (item.riskTier === 'safeRebuildable' ? 't1Short' : item.riskTier === 'cautionHistory' ? 't2Short' : 't3Short')))}</span>
    </div>
    <div class="tt-grid">
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipReclaimable'))}</span>
        <span class="tt-v mono tabular">${escapeHtml(formatBytes(size.reclaimableNowBytes || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipPhysical'))}</span>
        <span class="tt-v mono tabular">${escapeHtml(formatBytes(size.physicalBytes || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipLogical'))}</span>
        <span class="tt-v mono tabular">${escapeHtml(formatBytes(size.logicalBytes || 0))}${isSparse ? ` · ${escapeHtml(t('treemap.tooltipSparse'))}` : ''}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipShared'))}</span>
        <span class="tt-v mono tabular">${escapeHtml(formatBytes(size.sharedHardlinkBytes || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipFiles'))}</span>
        <span class="tt-v mono tabular">${escapeHtml(formatCount(size.fileCount || 0))}</span>
      </div>
      <div class="tt-kv">
        <span class="tt-k">${escapeHtml(t('treemap.tooltipModified'))}</span>
        <span class="tt-v">${escapeHtml(formatRelativeTime(item.lastModifiedMs))} <span class="tt-date">(${escapeHtml(formatDateTime(item.lastModifiedMs))})</span></span>
      </div>
    </div>
    <div class="tt-footer">
      <span class="safety-chip safety-chip-static safety-${escapeHtml(status)}">${escapeHtml(t('safety.' + status))}</span>
      <span class="chip chip-neutral">${escapeHtml(t('strategy.' + strat.kind))}</span>
      ${
        primaryReason
          ? `<span class="tt-reason">${escapeHtml(primaryReason.message)}</span>`
          : ''
      }
      <span class="tt-hint">
        ${escapeHtml(isItemBlocked(item) ? t('safety.blockedHint') : isSelected ? t('treemap.tooltipSelected') : t('treemap.tooltipClickSelect'))}
      </span>
    </div>
  `;

  tt.classList.remove('hidden');
  positionTooltip(tt, clientX, clientY);
}

// ============================================================================
// TREEMAP V2 SVG RENDERER (Per-Tile clipPath, Gradients, 3-Tier Adaptive Labels)
// ============================================================================
function extractSvgInner(svgMarkup) {
  const m = String(svgMarkup || '').match(/<svg[^>]*>([\s\S]*?)<\/svg>/i);
  return m ? m[1] : '';
}

function renderItemTileSvg(tile, cat, rank, selectedIds, themeKey, clipDefs, clipIdCounter) {
  const item = tile.item;
  const blocked = isItemBlocked(item);
  const selected = selectedIds.has(item.id);
  const inset = 2;
  const x = tile.x + inset;
  const y = tile.y + inset;
  const w = Math.max(0, tile.w - inset * 2);
  const h = Math.max(0, tile.h - inset * 2);
  if (w < 3 || h < 3) return '';

  const clipId = `tm-clip-${clipIdCounter.n++}`;
  clipDefs.push(
    `<clipPath id="${clipId}"><rect x="${(x + 2).toFixed(1)}" y="${(y + 2).toFixed(1)}" width="${Math.max(0, w - 4).toFixed(1)}" height="${Math.max(0, h - 4).toFixed(1)}" rx="5" /></clipPath>`
  );

  const gradId = blocked ? `tm-grad-${cat}-blocked` : `tm-grad-${cat}-v${rank % 3}`;
  const baseStroke = themeKey === 'light' ? 'rgba(255, 255, 255, 0.72)' : 'rgba(8, 10, 16, 0.58)';
  const stroke = selected ? 'rgba(255, 255, 255, 0.94)' : baseStroke;
  const strokeWidth = selected ? 1.8 : 1.2;

  // Reserve top-right 28px safe margin whenever badge is shown (or tile is wide enough to keep stable)
  const hasTopRightBadge = (selected || blocked) && w >= 28 && h >= 28;
  const rightMargin = hasTopRightBadge || w >= 96 ? 28 : 8;

  // 3-Tier Adaptive Label Layout:
  // Tier 1 (Large): w >= 166 && h >= 74 -> tool icon + title + bold tabular size + risk chip (+ path if h >= 100)
  // Tier 2 (Medium): (w >= 64 && h >= 32) || (w >= 54 && h >= 44) -> crisp truncated title + size (never blank narrow rects!)
  // Tier 3 (Tiny): clean minimal gradient tile with hover tooltip
  const isLarge = w >= 166 && h >= 74;
  const isMedium = !isLarge && ((w >= 64 && h >= 32) || (w >= 54 && h >= 44));

  const showInspectBtn = isLarge && w >= 186 && h >= 84;
  let labelsSvg = '';
  const sizeText = formatBytes(tile.value, 1);

  if (isLarge) {
    const toolMeta = getItemToolMeta(item);
    const toolInner = extractSvgInner(toolMeta.svg);
    const iconOffset = 20;
    const titleAvailPx = w - 12 - iconOffset - rightMargin;
    const titleStr = fitTextToPixels(item.name, titleAvailPx, 12.5);
    const riskStr = riskShortLabel(item.riskTier);
    const sizeWidthEst = sizeText.length * 7.6;
    const riskX = x + 10 + sizeWidthEst + 8;
    const showRiskChip = riskX + 28 < x + w - 8;
    const showPath = h >= 100 && w >= 176;
    const pathRightPad = showInspectBtn ? 36 : 16;
    const pathAvailPx = Math.max(24, w - 10 - pathRightPad);
    // Monospace advance (~0.64 * fontSize) with CJK-aware visual width truncation
    const pathMaxUnits = pathAvailPx / (10.5 * 0.64);
    const pathStr = showPath
      ? truncateByVisualWidth(middleEllipsis(item.displayPath || item.path, 48), pathMaxUnits)
      : '';

    labelsSvg = `
      <g clip-path="url(#${clipId})" pointer-events="none">
        <svg class="tm-tile-tool-svg" x="${(x + 9).toFixed(1)}" y="${(y + 9).toFixed(1)}" width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="rgba(255,255,255,0.92)" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">
          ${toolInner}
        </svg>
        <text class="tm-label-name" x="${(x + 9 + iconOffset).toFixed(1)}" y="${(y + 20.5).toFixed(1)}" font-size="12.5">${escapeHtml(titleStr)}</text>
        <text class="tm-label-size-lg" x="${(x + 10).toFixed(1)}" y="${(y + 42).toFixed(1)}" font-size="13.5">${escapeHtml(sizeText)}</text>
        ${
          showRiskChip
            ? `<rect x="${riskX.toFixed(1)}" y="${(y + 30.5).toFixed(1)}" width="24" height="15" rx="4" fill="rgba(0,0,0,0.26)" stroke="rgba(255,255,255,0.28)" stroke-width="0.8" />
               <text class="tm-label-chip" x="${(riskX + 12).toFixed(1)}" y="${(y + 41.2).toFixed(1)}" text-anchor="middle" font-size="9.5">${escapeHtml(riskStr)}</text>`
            : ''
        }
        ${
          showPath
            ? `<text class="tm-label-path" x="${(x + 10).toFixed(1)}" y="${(y + 62).toFixed(1)}" font-size="10.5">${escapeHtml(pathStr)}</text>`
            : ''
        }
      </g>
    `;
  } else if (isMedium) {
    const titleFont = w < 78 ? 10.5 : 11.5;
    const titleAvailPx = Math.max(18, w - 10 - rightMargin);
    const titleStr = fitTextToPixels(item.name, titleAvailPx, titleFont);
    const showSize = h >= 42;
    const sizeFit = showSize ? fitTextToPixels(sizeText, Math.max(18, w - 14), 10) : '';

    labelsSvg = `
      <g clip-path="url(#${clipId})" pointer-events="none">
        <text class="tm-label-name" x="${(x + 7).toFixed(1)}" y="${(y + 17.5).toFixed(1)}" font-size="${titleFont}">${escapeHtml(titleStr)}</text>
        ${
          showSize
            ? `<text class="tm-label-size" x="${(x + 7).toFixed(1)}" y="${(y + 33).toFixed(1)}" font-size="10">${escapeHtml(sizeFit)}</text>`
            : ''
        }
      </g>
    `;
  }

  // Top-right badge: Selected checkmark OR Blocked padlock (never collides with CJK-truncated text!)
  let cornerBadgeSvg = '';
  if (hasTopRightBadge) {
    const bx = x + w - 13;
    const by = y + 13;
    if (selected) {
      cornerBadgeSvg = `
        <g class="tm-check-badge" pointer-events="none">
          <circle cx="${bx.toFixed(1)}" cy="${by.toFixed(1)}" r="8" fill="rgba(255,255,255,0.95)" />
          <polyline
            points="${(bx - 3.4).toFixed(1)},${(by + 0.2).toFixed(1)} ${(bx - 0.9).toFixed(1)},${(by + 2.7).toFixed(1)} ${(bx + 3.6).toFixed(1)},${(by - 2.4).toFixed(1)}"
            fill="none"
            stroke="#0f172a"
            stroke-width="1.9"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </g>
      `;
    } else if (blocked) {
      cornerBadgeSvg = `
        <g class="tm-lock-badge" pointer-events="none">
          <circle cx="${bx.toFixed(1)}" cy="${by.toFixed(1)}" r="8" fill="rgba(15,23,42,0.52)" stroke="rgba(255,255,255,0.28)" stroke-width="0.9" />
          <rect x="${(bx - 3.2).toFixed(1)}" y="${(by - 0.5).toFixed(1)}" width="6.4" height="4.6" rx="1" fill="none" stroke="rgba(255,255,255,0.88)" stroke-width="1.2" />
          <path d="M ${(bx - 2).toFixed(1)} ${(by - 0.5).toFixed(1)} v -1.6 a 2 2 0 0 1 4 0 v 1.6" fill="none" stroke="rgba(255,255,255,0.88)" stroke-width="1.2" stroke-linecap="round" />
        </g>
      `;
    }
  }

  // Optional bottom-right subtle Inspect icon button on large tiles
  const inspectBtnSvg = showInspectBtn
    ? `
      <g class="tm-inspect-btn" data-inspect-item="${escapeHtml(item.id)}" role="button" aria-label="${escapeHtml(t('treemap.sunburstInspect'))}">
        <rect x="${(x + w - 26).toFixed(1)}" y="${(y + h - 25).toFixed(1)}" width="19" height="19" rx="5" fill="rgba(0,0,0,0.28)" stroke="rgba(255,255,255,0.25)" stroke-width="0.8" />
        <circle cx="${(x + w - 16.5).toFixed(1)}" cy="${(y + h - 15.5).toFixed(1)}" r="2" fill="none" stroke="rgba(255,255,255,0.9)" stroke-width="1.2" />
        <path d="M ${(x + w - 22.5).toFixed(1)} ${(y + h - 15.5).toFixed(1)} q 6 -4.5 12 0 q -6 4.5 -12 0 z" fill="none" stroke="rgba(255,255,255,0.9)" stroke-width="1.15" />
      </g>
    `
    : '';

  return `
    <g class="tm-tile ${blocked ? 'is-blocked' : ''} ${selected ? 'is-selected' : ''}" data-item-id="${escapeHtml(item.id)}">
      <rect
        class="tm-tile-rect"
        x="${x.toFixed(1)}"
        y="${y.toFixed(1)}"
        width="${w.toFixed(1)}"
        height="${h.toFixed(1)}"
        rx="7"
        fill="url(#${gradId})"
        stroke="${stroke}"
        stroke-width="${strokeWidth}"
      />
      ${
        w >= 36 && h >= 20
          ? `<line x1="${(x + 6).toFixed(1)}" y1="${(y + 1).toFixed(1)}" x2="${(x + w - 6).toFixed(1)}" y2="${(y + 1).toFixed(1)}" stroke="rgba(255,255,255,0.2)" stroke-width="1" pointer-events="none" />`
          : ''
      }
      ${
        blocked
          ? `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${h.toFixed(1)}" rx="7" fill="url(#tm-blocked-hatch)" pointer-events="none" />`
          : ''
      }
      ${labelsSvg}
      ${cornerBadgeSvg}
      ${inspectBtnSvg}
    </g>
  `;
}

function drawTreemapSvg(stageEl, state) {
  const { scanReport, treemap, selectedIds, resolvedTheme } = state;
  const width = Math.max(300, Math.floor(stageEl.clientWidth));
  const height = Math.max(340, Math.floor(stageEl.clientHeight));
  const themeKey = resolvedTheme === 'light' ? 'light' : 'dark';
  const themeGrads = TREEMAP_GRADIENTS[themeKey];

  const items = scanReport?.items || [];
  const metric = treemap.metric;
  const drillCat = treemap.drillCategory;
  const padding = 8;

  const clipDefs = [];
  const clipIdCounter = { n: 1 };

  const gradientDefs = CATEGORY_ORDER.map((cat) => {
    const g = themeGrads[cat] || themeGrads.agentData;
    const headerDef = `
      <linearGradient id="tm-hdr-${cat}" x1="0%" y1="0%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="${g.header[0]}" />
        <stop offset="100%" stop-color="${g.header[1]}" />
      </linearGradient>
    `;
    const variantDefs = g.variants
      .map(
        (pair, i) => `
      <linearGradient id="tm-grad-${cat}-v${i}" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="${pair[0]}" />
        <stop offset="100%" stop-color="${pair[1]}" />
      </linearGradient>
    `
      )
      .join('');
    const blockedDef = `
      <linearGradient id="tm-grad-${cat}-blocked" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="${g.blocked[0]}" />
        <stop offset="100%" stop-color="${g.blocked[1]}" />
      </linearGradient>
    `;
    return headerDef + variantDefs + blockedDef;
  }).join('');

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
    bodySvg = tiles
      .map((tile, rank) =>
        renderItemTileSvg(tile, drillCat, rank, selectedIds, themeKey, clipDefs, clipIdCounter)
      )
      .join('');
  } else {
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
      if (gw < 10 || gh < 10) continue;

      const headerH = gh >= 60 && gw >= 112 ? 26 : 0;
      const innerRect = {
        x: gx + 3,
        y: gy + headerH + 3,
        w: Math.max(0, gw - 6),
        h: Math.max(0, gh - headerH - 6)
      };

      const childTiles = squarify(cr.catItems, innerRect);
      const tilesSvg = childTiles
        .map((tile, rank) =>
          renderItemTileSvg(tile, cr.cat, rank, selectedIds, themeKey, clipDefs, clipIdCounter)
        )
        .join('');

      let headerSvg = '';
      if (headerH > 0) {
        const hdrClipId = `tm-hdr-clip-${clipIdCounter.n++}`;
        const textAvailPx = Math.max(16, gw - 34); // Reserve 10px left + 24px right for chevron
        clipDefs.push(
          `<clipPath id="${hdrClipId}"><rect x="${(gx + 6).toFixed(1)}" y="${(gy + 1).toFixed(1)}" width="${textAvailPx.toFixed(1)}" height="${headerH}" /></clipPath>`
        );
        const rawHeader = `${t('categories.' + cr.cat)} · ${formatBytes(cr.value, 1)}`;
        const fittedHeader = fitTextToPixels(rawHeader, textAvailPx, 11.5);

        headerSvg = `
          <g class="tm-group-header" data-drill-cat="${escapeHtml(cr.cat)}">
            <rect
              class="tm-group-bar"
              x="${(gx + 1).toFixed(1)}"
              y="${(gy + 1).toFixed(1)}"
              width="${Math.max(0, gw - 2).toFixed(1)}"
              height="${headerH}"
              rx="8"
              fill="url(#tm-hdr-${escapeHtml(cr.cat)})"
            />
            <g clip-path="url(#${hdrClipId})" pointer-events="none">
              <text class="tm-label-name" x="${(gx + 10).toFixed(1)}" y="${(gy + 18).toFixed(1)}" font-size="11.5">${escapeHtml(fittedHeader)}</text>
            </g>
            <text class="tm-header-chevron" x="${(gx + gw - 14).toFixed(1)}" y="${(gy + 18.5).toFixed(1)}" font-size="14" pointer-events="none">›</text>
          </g>
        `;
      }

      groupChunks.push(`
        <g class="tm-group">
          <rect
            x="${gx.toFixed(1)}"
            y="${gy.toFixed(1)}"
            width="${gw.toFixed(1)}"
            height="${gh.toFixed(1)}"
            rx="10"
            fill="var(--bg-surface-elevated)"
            stroke="var(--border-default)"
            stroke-width="1"
          />
          ${headerSvg}
          ${tilesSvg}
        </g>
      `);
    }
    bodySvg = groupChunks.join('');
  }

  if (!bodySvg) {
    stageEl.innerHTML = `
      <div class="empty-state empty-state-stage">
        <h3 class="empty-title">${escapeHtml(t('treemap.emptyTitle'))}</h3>
        <p class="empty-desc">${escapeHtml(t('treemap.emptyDesc'))}</p>
      </div>
    `;
    return;
  }

  stageEl.innerHTML = `
    <svg class="treemap-svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${escapeHtml(t('nav.treemap'))}">
      <defs>
        <pattern id="tm-blocked-hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="8" stroke="rgba(255,255,255,0.22)" stroke-width="1.8" />
        </pattern>
        ${gradientDefs}
        ${clipDefs.join('')}
      </defs>
      ${bodySvg}
    </svg>
  `;
}

// ============================================================================
// VISUALIZATION STUDIO ENTRYPOINT (Treemap v2 ⇄ Sunburst)
// ============================================================================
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
        <div class="empty-state anim-enter">
          <div class="empty-icon" aria-hidden="true">
            ${renderIcon('treemap', '', 24)}
          </div>
          <h2 class="empty-title">${escapeHtml(t('treemap.emptyTitle'))}</h2>
          <p class="empty-desc">${escapeHtml(t('treemap.emptyDesc'))}</p>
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

  const drillCat = treemap.drillCategory || null;
  const metric = treemap.metric || 'reclaimable';
  const vizMode = treemap.vizMode === 'sunburst' ? 'sunburst' : 'treemap';
  const hiddenZeroCount = countHiddenZeroItems(scanReport.items, drillCat, metric);

  const hiddenPillHtml =
    hiddenZeroCount > 0
      ? `
      <div class="viz-hidden-pill" role="status">
        <span class="viz-hidden-icon" aria-hidden="true">${renderIcon('info', '', 13)}</span>
        <span class="tabular">${escapeHtml(
          hiddenZeroCount === 1
            ? t('treemap.hiddenZeroOneBadge')
            : t('treemap.hiddenZeroBadge', { count: hiddenZeroCount })
        )}</span>
        <button type="button" class="viz-hidden-switch" data-metric="physical">
          ${escapeHtml(t('treemap.switchToPhysical'))}
        </button>
      </div>
    `
      : '';

  container.innerHTML = `
    <div class="view-container viz-studio-container">
      <div class="treemap-toolbar viz-toolbar">
        <div class="viz-toolbar-left">
          <div class="breadcrumbs" aria-label="Space map breadcrumbs">
            <button type="button" class="crumb-btn ${!drillCat ? 'active' : ''}" data-crumb="root">
              ${escapeHtml(t('treemap.allCategories'))}
            </button>
            ${
              drillCat
                ? `<span class="crumb-sep" aria-hidden="true">${renderIcon('chevronRight', '', 12)}</span>
                   <button type="button" class="crumb-btn active" data-crumb="${escapeHtml(drillCat)}">
                     <span class="cat-dot cat-${escapeHtml(drillCat)}"></span>
                     <span>${escapeHtml(t('categories.' + drillCat))}</span>
                   </button>`
                : ''
            }
          </div>
          ${hiddenPillHtml}
        </div>

        <div class="viz-toolbar-right">
          <div class="segmented-control" role="group" aria-label="Visualization mode">
            <button type="button" class="seg-btn seg-btn-icon ${vizMode === 'treemap' ? 'active' : ''}" data-viz-mode="treemap">
              ${renderIcon('treemap', '', 13)}
              <span>${escapeHtml(t('treemap.modeTreemap'))}</span>
            </button>
            <button type="button" class="seg-btn seg-btn-icon ${vizMode === 'sunburst' ? 'active' : ''}" data-viz-mode="sunburst">
              ${renderIcon('sunburst', '', 13)}
              <span>${escapeHtml(t('treemap.modeSunburst'))}</span>
            </button>
          </div>

          <div class="segmented-control" role="group" aria-label="Size metric">
            <button type="button" class="seg-btn ${metric === 'reclaimable' ? 'active' : ''}" data-metric="reclaimable">
              ${escapeHtml(t('treemap.metricReclaimable'))}
            </button>
            <button type="button" class="seg-btn ${metric === 'physical' ? 'active' : ''}" data-metric="physical">
              ${escapeHtml(t('treemap.metricPhysical'))}
            </button>
          </div>

          <button type="button" class="btn btn-secondary btn-sm" data-action="select-cat-safe">
            <span class="btn-icon" aria-hidden="true">${renderIcon('shieldCheck', '', 13)}</span>
            <span>${escapeHtml(t('treemap.selectCategorySafe'))}</span>
          </button>
        </div>
      </div>

      <div class="viz-hint-bar">
        <span>${escapeHtml(vizMode === 'sunburst' ? t('treemap.sunburstHint') : t('treemap.drillHint'))}</span>
      </div>

      <div id="treemap-stage" class="treemap-stage ${vizMode === 'sunburst' ? 'is-sunburst' : ''}"></div>
    </div>
  `;

  const stageEl = container.querySelector('#treemap-stage');
  const itemMap = new Map((scanReport.items || []).map((i) => [i.id, i]));

  if (vizMode === 'sunburst') {
    renderSunburstStage(stageEl, state, {
      showTooltip: (item, x, y) => showTooltipForItem(item, x, y, getState().selectedIds.has(item.id)),
      hideTooltip
    });
  } else {
    drawTreemapSvg(stageEl, state);

    stageEl.addEventListener('mousemove', (e) => {
      if (e.target.closest('.tm-inspect-btn')) {
        hideTooltip();
        return;
      }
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

    if (typeof ResizeObserver !== 'undefined') {
      let rafId = null;
      activeResizeObserver = new ResizeObserver(() => {
        if (rafId) cancelAnimationFrame(rafId);
        rafId = requestAnimationFrame(() => {
          if (document.body.contains(stageEl) && getState().treemap.vizMode !== 'sunburst') {
            drawTreemapSvg(stageEl, getState());
          }
        });
      });
      activeResizeObserver.observe(stageEl);
    }
  }

  container.onclick = (e) => {
    // 1. Breadcrumb navigation
    const crumb = e.target.closest('[data-crumb]');
    if (crumb) {
      hideTooltip();
      const target = crumb.getAttribute('data-crumb');
      setState(
        { treemap: { ...getState().treemap, drillCategory: target === 'root' ? null : target } },
        'treemap'
      );
      return;
    }

    // 2. Treemap ⇄ Sunburst view toggle
    const modeBtn = e.target.closest('[data-viz-mode]');
    if (modeBtn) {
      hideTooltip();
      const nextMode = modeBtn.getAttribute('data-viz-mode');
      if (nextMode !== getState().treemap.vizMode) {
        setState({ treemap: { ...getState().treemap, vizMode: nextMode } }, 'treemap');
      }
      return;
    }

    // 3. Reclaimable ⇄ Physical metric toggle (including 1-click from 0-Byte Advisory Pill)
    const metricBtn = e.target.closest('[data-metric]');
    if (metricBtn) {
      hideTooltip();
      setState(
        { treemap: { ...getState().treemap, metric: metricBtn.getAttribute('data-metric') } },
        'treemap'
      );
      return;
    }

    // 4. Select Safe T1 in current view
    if (e.target.closest('[data-action="select-cat-safe"]')) {
      callbacks.selectSafeT1(getState().treemap.drillCategory);
      return;
    }

    // 5. Explicit Inspect icon button (Treemap tile info badge or Sunburst legend eye button)
    const inspectBtn = e.target.closest('[data-inspect-item]');
    if (inspectBtn) {
      e.stopPropagation();
      hideTooltip();
      const id = inspectBtn.getAttribute('data-inspect-item');
      const item = itemMap.get(id);
      if (item && typeof callbacks.inspectItem === 'function') {
        callbacks.inspectItem(item);
      }
      return;
    }

    // 6. Treemap category header drill-down
    const groupHeader = e.target.closest('.tm-group-header[data-drill-cat]');
    if (groupHeader) {
      hideTooltip();
      const cat = groupHeader.getAttribute('data-drill-cat');
      setState({ treemap: { ...getState().treemap, drillCategory: cat } }, 'treemap');
      return;
    }

    // 7. Sunburst inner category arc drill-down / zoom-out
    const sbInnerArc = e.target.closest('.sb-inner-arc[data-drill-target]');
    if (sbInnerArc) {
      hideTooltip();
      const target = sbInnerArc.getAttribute('data-drill-target');
      setState(
        { treemap: { ...getState().treemap, drillCategory: target === 'root' ? null : target } },
        'treemap'
      );
      return;
    }

    // 8. Item interaction (Treemap tile, Sunburst outer arc, or Sunburst side legend row)
    const itemTarget = e.target.closest(
      '.tm-tile[data-item-id], .sb-outer-group[data-item-id], .sb-legend-row[data-sb-legend-item]'
    );
    if (itemTarget) {
      const id =
        itemTarget.getAttribute('data-item-id') || itemTarget.getAttribute('data-sb-legend-item');
      const item = itemMap.get(id);
      if (!item) return;

      if (e.shiftKey && typeof callbacks.inspectItem === 'function') {
        hideTooltip();
        callbacks.inspectItem(item);
        return;
      }

      if (isItemBlocked(item)) {
        callbacks.showToast(getBlockedReasonText(item), 'warn');
        return;
      }
      toggleItemSelection(id);
    }
  };
}
