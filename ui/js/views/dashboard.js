// Flagship Above-the-Fold Overview Bento Dashboard:
// 36px Collapsible Advisory Pill Strip, 12-Col Hero Bento (Interactive SVG Donut Ring +
// 2x2 Quick Cleanup Presets + Cumulative Savings Sparkline), 4-Category Bento Grid,
// and Upgraded Top Space Hogs with Tool SVG Badges & click-to-inspect.
import { t, getGuidance, formatDoctorNotice } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  splitFormattedBytes,
  formatCount,
  middleEllipsis,
  normalizeStrategy
} from '../format.js';
import { renderIcon, getCategoryIcon, getItemToolIcon } from '../icons.js';
import {
  CATEGORY_ORDER,
  getState,
  setState,
  isItemBlocked,
  toggleItemSelection
} from '../state.js';
import { computePresetsFromItems } from '../ipc.js';

const PRESET_META = {
  safeQuick: {
    icon: 'shieldCheck',
    tone: 'safe',
    titleKey: 'dashboard.presetSafeQuickTitle',
    descKey: 'dashboard.presetSafeQuickDesc'
  },
  aiMediaLogs: {
    icon: 'catAgentData',
    tone: 'agent',
    titleKey: 'dashboard.presetAiMediaLogsTitle',
    descKey: 'dashboard.presetAiMediaLogsDesc'
  },
  staleBuilds: {
    icon: 'catProjectBuilds',
    tone: 'build',
    titleKey: 'dashboard.presetStaleBuildsTitle',
    descKey: 'dashboard.presetStaleBuildsDesc'
  },
  deepCaches: {
    icon: 'catModelsDocker',
    tone: 'model',
    titleKey: 'dashboard.presetDeepCachesTitle',
    descKey: 'dashboard.presetDeepCachesDesc'
  }
};

function riskShortLabel(riskTier) {
  if (riskTier === 'safeRebuildable') return t('risk.t1Short');
  if (riskTier === 'cautionHistory') return t('risk.t2Short');
  return t('risk.t3Short');
}

function formatRunCountLabel(count) {
  const n = Number(count) || 0;
  return n === 1 ? t('dashboard.savingsRunsOne') : t('dashboard.savingsRuns', { count: n });
}

// ============================================================================
// 1. 36PX COLLAPSIBLE ADVISORY PILL STRIP
// ============================================================================
function buildAdvisoryPills(state) {
  const pills = [];
  const { doctor, scanReport, isMockMode, dismissedBanners } = state;

  if (isMockMode && !dismissedBanners.has('demo')) {
    pills.push({
      id: 'demo',
      variant: 'info',
      icon: 'info',
      pillLabel: t('dashboard.advisoryDemoPill'),
      title: t('app.demoBannerTitle'),
      detail: t('app.demoBannerDesc'),
      quickAction: null,
      detailAction: null,
      extraHtml: ''
    });
  }

  const skippedPaths = scanReport?.skippedPermissions || [];
  const skippedCount = skippedPaths.length;
  const needsFda = doctor?.os === 'macos' && doctor?.hasFullDiskAccess === false;
  if ((needsFda || skippedCount > 0) && !dismissedBanners.has('fda')) {
    const skippedListHtml =
      skippedCount > 0
        ? `<details class="advisory-skipped-details">
            <summary>${escapeHtml(t('dashboard.skippedPathsToggle', { count: skippedCount }))}</summary>
            <div class="advisory-skipped-list mono">
              ${skippedPaths.map((p) => `<div>${escapeHtml(p)}</div>`).join('')}
            </div>
          </details>`
        : '';

    pills.push({
      id: 'fda',
      variant: 'warn',
      icon: 'shieldAlert',
      pillLabel:
        skippedCount > 0
          ? t('dashboard.advisoryFdaPill', { count: skippedCount })
          : t('dashboard.advisoryFdaPillNoSkip'),
      title: t('dashboard.fdaTitle'),
      detail: t('dashboard.fdaDesc', { count: skippedCount }),
      quickAction: needsFda
        ? { action: 'open-fda', label: t('dashboard.fdaButton') }
        : null,
      detailAction: needsFda
        ? { action: 'open-fda', label: t('dashboard.fdaButton') }
        : null,
      extraHtml: skippedListHtml
    });
  }

  const vmItems = (scanReport?.items || []).filter((item) => {
    const strat = normalizeStrategy(item.strategy);
    return strat.kind === 'advisoryOnly' || (item.tags || []).includes('vm-disk');
  });

  if (vmItems.length > 0 && !dismissedBanners.has('vm')) {
    const first = vmItems[0];
    const strat = normalizeStrategy(first.strategy);
    const guide = getGuidance(strat.guidanceKey || 'docker_raw_macos');
    const leafName = (first.displayPath || first.path || 'VM Disk').split(/[\\/]/).pop();
    const physStr = formatBytes(first.size?.physicalBytes || 0);
    const logStr = formatBytes(first.size?.logicalBytes || 0);

    pills.push({
      id: 'vm',
      variant: 'info',
      icon: 'hardDrive',
      pillLabel: t('dashboard.advisoryVmPill', { name: leafName, phys: physStr, log: logStr }),
      title: guide.title || t('dashboard.vmAdvisoryTitle'),
      detail: `${first.displayPath || first.path} — ${t('dashboard.physicalOnDisk')}: ${physStr} / ${t('dashboard.logicalSize')}: ${logStr}. ${guide.steps || t('dashboard.vmAdvisoryDesc')}`,
      quickAction: null,
      detailAction: null,
      extraHtml: ''
    });
  }

  // Surface any remaining actionable Doctor notices (APFS CoW is promoted to a Hero micro-badge)
  const extraNotices = (doctor?.notices || []).filter((n) => {
    if (!n || !n.code) return false;
    const code = String(n.code).toLowerCase();
    if (code === 'macos_fda_missing') return false;
    if (code === 'apfs_cow_awareness') return false;
    if (code === 'vm_disk_compaction' && vmItems.length > 0) return false;
    return !dismissedBanners.has(`notice:${code}`);
  });

  for (const notice of extraNotices) {
    const code = String(notice.code).toLowerCase();
    const localized = formatDoctorNotice(notice);
    pills.push({
      id: `notice:${code}`,
      variant: notice.severity === 'warn' ? 'warn' : 'info',
      icon: notice.severity === 'warn' ? 'alertTriangle' : 'info',
      pillLabel: localized.title,
      title: localized.title,
      detail: localized.detail,
      quickAction: null,
      detailAction:
        code === 'scan_roots_empty'
          ? { action: 'open-settings', label: t('nav.settings') }
          : null,
      extraHtml: ''
    });
  }

  return pills;
}

function renderAdvisoryStrip(state) {
  const pills = buildAdvisoryPills(state);
  if (pills.length === 0) return '';

  const expandedId = state.expandedAdvisory;
  const activePill = pills.find((p) => p.id === expandedId) || null;

  const chipsHtml = pills
    .map((p) => {
      const isExpanded = activePill && activePill.id === p.id;
      return `
        <div class="advisory-pill-group advisory-pill-${escapeHtml(p.variant)} ${isExpanded ? 'is-expanded' : ''}">
          <button
            type="button"
            class="advisory-pill-btn"
            data-toggle-advisory="${escapeHtml(p.id)}"
            aria-expanded="${isExpanded ? 'true' : 'false'}"
          >
            <span class="advisory-pill-icon" aria-hidden="true">${renderIcon(p.icon, '', 13)}</span>
            <span class="advisory-pill-text">${escapeHtml(p.pillLabel)}</span>
            <span class="advisory-pill-chevron" aria-hidden="true">${renderIcon('chevronDown', '', 12)}</span>
          </button>
          ${
            p.quickAction
              ? `<button type="button" class="advisory-pill-action" data-action="${escapeHtml(p.quickAction.action)}">${escapeHtml(p.quickAction.label)}</button>`
              : ''
          }
          <button
            type="button"
            class="advisory-pill-dismiss"
            data-dismiss-banner="${escapeHtml(p.id)}"
            title="${escapeHtml(t('dashboard.advisoryDismiss'))}"
            aria-label="${escapeHtml(t('dashboard.advisoryDismiss'))}"
          >${renderIcon('x', '', 11)}</button>
        </div>
      `;
    })
    .join('');

  const detailCardHtml = activePill
    ? `
      <div class="advisory-detail-card advisory-detail-${escapeHtml(activePill.variant)} anim-enter" role="region" aria-label="${escapeHtml(activePill.title)}">
        <div class="advisory-detail-body">
          <span class="advisory-detail-icon" aria-hidden="true">${renderIcon(activePill.icon, '', 16)}</span>
          <div class="advisory-detail-copy">
            <p class="advisory-detail-title">${escapeHtml(activePill.title)}</p>
            <p class="advisory-detail-text">${escapeHtml(activePill.detail)}</p>
            ${activePill.extraHtml}
          </div>
        </div>
        <div class="advisory-detail-actions">
          ${
            activePill.detailAction
              ? `<button type="button" class="btn btn-secondary btn-xs" data-action="${escapeHtml(activePill.detailAction.action)}">${escapeHtml(activePill.detailAction.label)}</button>`
              : ''
          }
          <button type="button" class="btn btn-ghost btn-xs" data-dismiss-banner="${escapeHtml(activePill.id)}">${escapeHtml(t('dashboard.advisoryDismiss'))}</button>
        </div>
      </div>
    `
    : '';

  return `
    <section class="advisory-strip-wrap" aria-label="Advisories">
      <div class="advisory-pill-strip">${chipsHtml}</div>
      ${detailCardHtml}
    </section>
  `;
}

// ============================================================================
// 2. INTERACTIVE ANIMATED SVG DONUT RING GAUGE
// ============================================================================
function renderDonutGauge(totals, catSummaryMap, totalItemsCount) {
  const cx = 90;
  const cy = 90;
  const r = 68;
  const circumference = 2 * Math.PI * r;

  const useReclaimable = (totals.reclaimableNowBytes || 0) > 0;
  const metricKey = useReclaimable ? 'reclaimableNowBytes' : 'physicalBytes';
  const metricTotal = Math.max(
    1,
    CATEGORY_ORDER.reduce((acc, cat) => acc + (catSummaryMap.get(cat)?.[metricKey] || 0), 0)
  );

  const activeSegments = CATEGORY_ORDER.map((cat) => {
    const cs = catSummaryMap.get(cat) || {
      itemCount: 0,
      physicalBytes: 0,
      reclaimableNowBytes: 0
    };
    return { cat, value: cs[metricKey] || 0, cs };
  }).filter((s) => s.value > 0);

  const gap = activeSegments.length > 1 ? 5.5 : 0;
  let cursorDeg = 0;

  const arcsSvg = activeSegments
    .map((seg, idx) => {
      const fraction = seg.value / metricTotal;
      const sweepDeg = fraction * 360;
      const rawArcLen = fraction * circumference;
      const arcLen = Math.max(4, rawArcLen - gap);
      const startAngle = cursorDeg - 90 + (gap / circumference) * 180;
      cursorDeg += sweepDeg;

      const split = splitFormattedBytes(seg.value, 2);
      const pct = Math.max(1, Math.round(fraction * 100));
      const catLabel = t(`categories.${seg.cat}`);

      return `
        <circle
          class="donut-arc cat-${escapeHtml(seg.cat)} anim-ring-draw"
          cx="${cx}"
          cy="${cy}"
          r="${r}"
          fill="none"
          stroke="var(--cat-color)"
          stroke-width="14"
          stroke-linecap="round"
          stroke-dasharray="${arcLen.toFixed(2)} ${circumference.toFixed(2)}"
          stroke-dashoffset="0"
          transform="rotate(${startAngle.toFixed(2)} ${cx} ${cy})"
          style="--ring-circumference:${arcLen.toFixed(2)};--ring-target-offset:0;animation-delay:${idx * 75}ms"
          tabindex="0"
          role="button"
          aria-label="${escapeHtml(`${catLabel}: ${split.value} ${split.unit} (${pct}%)`)}"
          data-donut-cat="${escapeHtml(seg.cat)}"
          data-donut-label="${escapeHtml(catLabel)}"
          data-donut-val="${escapeHtml(split.value)}"
          data-donut-unit="${escapeHtml(split.unit)}"
          data-donut-pct="${pct}"
          data-donut-items="${seg.cs.itemCount || 0}"
          data-filter-cat="${escapeHtml(seg.cat)}"
        />
      `;
    })
    .join('');

  const defaultSplit = splitFormattedBytes(totals.reclaimableNowBytes || 0, 2);
  const defaultKicker = t('dashboard.donutCenterLabel');
  const defaultSub = t('dashboard.itemsCount', { count: totalItemsCount });

  return `
    <div
      class="hero-donut-wrap"
      data-default-kicker="${escapeHtml(defaultKicker)}"
      data-default-val="${escapeHtml(defaultSplit.value)}"
      data-default-unit="${escapeHtml(defaultSplit.unit)}"
      data-default-sub="${escapeHtml(defaultSub)}"
    >
      <svg class="hero-donut-svg" viewBox="0 0 180 180" width="174" height="174" role="img" aria-label="${escapeHtml(t('dashboard.categoryShare'))}">
        <circle
          class="donut-track"
          cx="${cx}"
          cy="${cy}"
          r="${r}"
          fill="none"
          stroke-width="14"
        />
        ${arcsSvg}
      </svg>
      <div class="hero-donut-center" aria-live="polite">
        <span class="donut-center-kicker" id="donut-center-kicker">${escapeHtml(defaultKicker)}</span>
        <div class="donut-center-value tabular" id="donut-center-value">
          <span class="donut-num">${escapeHtml(defaultSplit.value)}</span><span class="donut-unit">${escapeHtml(defaultSplit.unit)}</span>
        </div>
        <span class="donut-center-sub tabular" id="donut-center-sub">${escapeHtml(defaultSub)}</span>
      </div>
    </div>
  `;
}

// ============================================================================
// 3. 2x2 QUICK CLEANUP PRESETS GRID
// ============================================================================
function renderPresetsGrid(presetsList) {
  const map = new Map((presetsList || []).map((p) => [p.id, p]));
  const order = ['safeQuick', 'aiMediaLogs', 'staleBuilds', 'deepCaches'];

  const cardsHtml = order
    .map((id, idx) => {
      const meta = PRESET_META[id];
      const preset = map.get(id) || {
        id,
        categoryFilter: 'all',
        itemIds: [],
        itemCount: 0,
        reclaimableBytes: 0
      };
      const hasItems = preset.itemCount > 0;
      const sizeStr = formatBytes(preset.reclaimableBytes || 0, 1);

      return `
        <button
          type="button"
          class="preset-card preset-tone-${meta.tone} ${hasItems ? '' : 'is-empty'} anim-enter stagger-${idx + 1}"
          data-apply-preset="${escapeHtml(id)}"
          title="${escapeHtml(t(meta.descKey))}"
        >
          <div class="preset-card-top">
            <span class="preset-icon-box" aria-hidden="true">${renderIcon(meta.icon, '', 15)}</span>
            <span class="preset-size-badge mono tabular">${escapeHtml(sizeStr)}</span>
          </div>
          <div class="preset-card-body">
            <span class="preset-title">${escapeHtml(t(meta.titleKey))}</span>
            <span class="preset-meta tabular">
              <span>${escapeHtml(t('dashboard.itemsCount', { count: preset.itemCount }))}</span>
              <span class="preset-arrow" aria-hidden="true">${renderIcon('chevronRight', '', 12)}</span>
            </span>
          </div>
        </button>
      `;
    })
    .join('');

  return `<div class="presets-grid" aria-label="${escapeHtml(t('dashboard.presetsTitle'))}">${cardsHtml}</div>`;
}

// ============================================================================
// 4. CUMULATIVE SAVINGS SPARKLINE CARD (SVG Smooth Curve + Day Hover)
// ============================================================================
function buildSmoothSvgPath(points) {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];

    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = p1.y + (p2.y - p0.y) / 6;
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = p2.y - (p3.y - p1.y) / 6;

    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

function renderSavingsSparklineCard(savingsStats) {
  const stats = savingsStats || {
    totalFreedBytes: 0,
    totalRuns: 0,
    totalItemsCleaned: 0,
    dailySeries: []
  };

  const series = Array.isArray(stats.dailySeries) ? stats.dailySeries : [];
  const totalSplit = splitFormattedBytes(stats.totalFreedBytes || 0, 1);
  const runsLabel = formatRunCountLabel(stats.totalRuns || 0);

  // Build cumulative curve over the 10-day window so the sparkline shows steady growth
  let running = 0;
  const cumulative = series.map((pt) => {
    running += Number(pt.freedBytes) || 0;
    return {
      date: pt.date || '',
      dailyBytes: Number(pt.freedBytes) || 0,
      runCount: Number(pt.runCount) || 0,
      cumBytes: running
    };
  });

  const maxCum = Math.max(1, ...cumulative.map((c) => c.cumBytes));
  const hasCurve = cumulative.length >= 2 && running > 0;

  const w = 280;
  const h = 64;
  const padX = 8;
  const padTop = 9;
  const padBottom = 8;
  const plotW = w - padX * 2;
  const plotH = h - padTop - padBottom;

  let svgBody = '';
  if (hasCurve) {
    const pts = cumulative.map((item, idx) => {
      const x = padX + (idx / Math.max(1, cumulative.length - 1)) * plotW;
      const ratio = item.cumBytes / maxCum;
      const y = padTop + plotH - ratio * plotH;
      const xPct = (x / w) * 100;
      const yPct = (y / h) * 100;
      return { x, y, xPct, yPct, ...item };
    });

    const linePath = buildSmoothSvgPath(pts);
    const lastPt = pts[pts.length - 1];
    const firstPt = pts[0];
    const areaPath = `${linePath} L ${lastPt.x.toFixed(1)} ${(h - padBottom).toFixed(1)} L ${firstPt.x.toFixed(1)} ${(h - padBottom).toFixed(1)} Z`;

    const stepW = plotW / Math.max(1, pts.length - 1);
    const hitTargets = pts
      .map((pt, idx) => {
        const hitX = Math.max(0, pt.x - stepW / 2);
        const hitW = idx === 0 || idx === pts.length - 1 ? stepW / 2 + padX : stepW;
        const shortDate = pt.date.length >= 10 ? pt.date.slice(5) : pt.date;
        const tooltip = t('dashboard.savingsDayTooltip', {
          date: shortDate,
          size: formatBytes(pt.dailyBytes, 1),
          runs: formatRunCountLabel(pt.runCount)
        });
        return `
          <rect
            class="spark-hit"
            x="${hitX.toFixed(1)}"
            y="0"
            width="${hitW.toFixed(1)}"
            height="${h}"
            fill="transparent"
            data-spark-idx="${idx}"
            data-spark-tip="${escapeHtml(tooltip)}"
            data-spark-x="${pt.x.toFixed(1)}"
            data-spark-xpct="${pt.xPct.toFixed(2)}"
            data-spark-ypct="${pt.yPct.toFixed(2)}"
          />
        `;
      })
      .join('');

    svgBody = `
      <svg class="savings-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="${escapeHtml(t('dashboard.savingsTitle'))}">
        <defs>
          <linearGradient id="as-savings-area-grad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--t1-color)" stop-opacity="0.34" />
            <stop offset="100%" stop-color="var(--t1-color)" stop-opacity="0.01" />
          </linearGradient>
        </defs>
        <line class="spark-baseline" x1="${padX}" y1="${h - padBottom}" x2="${w - padX}" y2="${h - padBottom}" vector-effect="non-scaling-stroke" />
        <path class="spark-area" d="${areaPath}" fill="url(#as-savings-area-grad)" />
        <path class="spark-line" d="${linePath}" fill="none" stroke="var(--t1-color)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke" />
        <line class="spark-hover-guide hidden" id="spark-hover-guide" x1="0" y1="${padTop - 2}" x2="0" y2="${h - padBottom}" vector-effect="non-scaling-stroke" />
        ${hitTargets}
      </svg>
      <span
        class="spark-dot-html"
        id="spark-dot-html"
        data-default-xpct="${lastPt.xPct.toFixed(2)}"
        data-default-ypct="${lastPt.yPct.toFixed(2)}"
        style="left:${lastPt.xPct.toFixed(2)}%;top:${lastPt.yPct.toFixed(2)}%"
        aria-hidden="true"
      ></span>
    `;
  } else {
    svgBody = `<div class="savings-empty-hint">${escapeHtml(t('dashboard.savingsNoData'))}</div>`;
  }

  return `
    <article class="savings-card anim-enter stagger-3">
      <div class="savings-card-head">
        <div class="savings-title-wrap">
          <span class="savings-icon" aria-hidden="true">${renderIcon('activity', '', 14)}</span>
          <span class="savings-title">${escapeHtml(t('dashboard.savingsTitle'))}</span>
        </div>
        <span class="chip chip-neutral tabular">${escapeHtml(runsLabel)}</span>
      </div>

      <div class="savings-value-row">
        <div class="savings-total tabular">
          <span class="savings-num">${escapeHtml(totalSplit.value)}</span><span class="savings-unit">${escapeHtml(totalSplit.unit)}</span>
        </div>
        <span class="savings-sub tabular" id="savings-hover-readout" data-default-text="${escapeHtml(t('dashboard.savings10d'))}">
          ${escapeHtml(t('dashboard.savings10d'))}
        </span>
      </div>

      <div class="savings-spark-wrap" id="savings-spark-wrap">
        ${svgBody}
      </div>
    </article>
  `;
}

// ============================================================================
// 5. MAIN DASHBOARD RENDER
// ============================================================================
export function renderDashboard(container, callbacks) {
  const state = getState();
  const { scanReport, scanStatus, selectedIds, doctor, savingsStats, presets } = state;

  if (!scanReport) {
    container.innerHTML = `
      <div class="view-container dashboard-bento">
        ${renderAdvisoryStrip(state)}
        <div class="empty-state anim-enter">
          <div class="empty-icon" aria-hidden="true">
            ${renderIcon('radar', '', 26)}
          </div>
          <h2 class="empty-title">${escapeHtml(t('dashboard.emptyTitle'))}</h2>
          <p class="empty-desc">${escapeHtml(t('dashboard.emptyDesc'))}</p>
          <button type="button" class="btn btn-primary" data-action="start-scan" ${scanStatus === 'scanning' ? 'disabled' : ''}>
            <span class="btn-icon" aria-hidden="true">${renderIcon('scan', '', 14)}</span>
            <span>${escapeHtml(scanStatus === 'scanning' ? t('toolbar.scanning') : t('dashboard.startFirstScan'))}</span>
          </button>
        </div>
      </div>
    `;
    bindDashboardEvents(container, callbacks, new Map(), new Map());
    return;
  }

  const items = scanReport.items || [];
  const itemMap = new Map(items.map((item) => [item.id, item]));
  const totals = scanReport.totals || {
    physicalBytes: 0,
    logicalBytes: 0,
    reclaimableNowBytes: 0,
    sharedHardlinkBytes: 0,
    cowEstimated: false,
    fileCount: 0
  };

  const hasSparse = (totals.logicalBytes || 0) > (totals.physicalBytes || 0) * 1.05;
  const hasCowNotice = (doctor?.notices || []).some(
    (n) => String(n?.code || '').toLowerCase() === 'apfs_cow_awareness'
  );
  const showCowBadge = Boolean(totals.cowEstimated || hasCowNotice);

  const catSummaryMap = new Map((scanReport.categories || []).map((c) => [c.category, c]));
  const totalPhysical = Math.max(1, totals.physicalBytes || 0);
  const heroSplit = splitFormattedBytes(totals.reclaimableNowBytes || 0, 2);

  // Resolve presets from store (with synchronous deterministic fallback over items)
  const resolvedPresets =
    Array.isArray(presets) && presets.length > 0 ? presets : computePresetsFromItems(items);
  const presetMap = new Map(resolvedPresets.map((p) => [p.id, p]));

  // Interactive donut legend chips under Hero card
  const metricKey = (totals.reclaimableNowBytes || 0) > 0 ? 'reclaimableNowBytes' : 'physicalBytes';
  const metricTotal = Math.max(
    1,
    CATEGORY_ORDER.reduce((acc, cat) => acc + (catSummaryMap.get(cat)?.[metricKey] || 0), 0)
  );
  const donutLegendHtml = CATEGORY_ORDER.map((cat) => {
    const cs = catSummaryMap.get(cat) || { physicalBytes: 0, reclaimableNowBytes: 0, itemCount: 0 };
    const val = cs[metricKey] || 0;
    const split = splitFormattedBytes(val, 2);
    const pct = val > 0 ? Math.max(1, Math.round((val / metricTotal) * 100)) : 0;
    const catLabel = t(`categories.${cat}`);

    return `
      <button
        type="button"
        class="donut-legend-btn cat-${cat}"
        data-donut-cat="${cat}"
        data-donut-label="${escapeHtml(catLabel)}"
        data-donut-val="${escapeHtml(split.value)}"
        data-donut-unit="${escapeHtml(split.unit)}"
        data-donut-pct="${pct}"
        data-donut-items="${cs.itemCount || 0}"
        data-filter-cat="${cat}"
      >
        <span class="cat-dot"></span>
        <span class="donut-legend-name">${escapeHtml(catLabel)}</span>
        <span class="donut-legend-size mono tabular">${escapeHtml(formatBytes(cs.reclaimableNowBytes || 0, 1))}</span>
      </button>
    `;
  }).join('');

  // 4-Category Bento Cards
  const categoryCardsHtml = CATEGORY_ORDER.map((cat, idx) => {
    const cs = catSummaryMap.get(cat) || {
      itemCount: 0,
      physicalBytes: 0,
      reclaimableNowBytes: 0,
      sharedHardlinkBytes: 0
    };
    const sharePct = Math.min(100, Math.round(((cs.physicalBytes || 0) / totalPhysical) * 100));
    const catSplit = splitFormattedBytes(cs.reclaimableNowBytes || 0, 1);

    return `
      <article class="category-card category-bento-card cat-${cat} anim-enter stagger-${idx + 1}" data-filter-cat="${cat}">
        <div class="category-bento-top">
          <div class="category-icon-box" aria-hidden="true">${getCategoryIcon(cat, '', 17)}</div>
          <button
            type="button"
            class="category-drill-btn"
            data-drill-cat="${cat}"
            title="${escapeHtml(t('dashboard.viewTreemap'))}"
            aria-label="${escapeHtml(`${t('categories.' + cat)} — ${t('dashboard.viewTreemap')}`)}"
          >
            ${renderIcon('treemap', '', 13)}
            <span>${escapeHtml(t('dashboard.viewTreemapShort'))}</span>
          </button>
        </div>

        <div class="category-bento-body">
          <h3 class="category-card-title" title="${escapeHtml(t(`categories.${cat}`))}">${escapeHtml(t(`categories.${cat}Short`))}</h3>
          <div class="category-bento-value tabular">
            <span class="category-bento-num">${escapeHtml(catSplit.value)}</span><span class="category-bento-unit">${escapeHtml(catSplit.unit)}</span>
          </div>
        </div>

        <div class="category-card-bar">
          <div class="category-card-bar-fill" style="width:${sharePct}%"></div>
        </div>

        <div class="category-bento-foot tabular">
          <span class="category-bento-count">${escapeHtml(t('dashboard.itemsCount', { count: cs.itemCount || 0 }))}</span>
          <span class="category-bento-phys mono" title="${cs.sharedHardlinkBytes > 0 ? escapeHtml(t('list.sharedSub', { size: formatBytes(cs.sharedHardlinkBytes, 1) })) : ''}">
            ${escapeHtml(formatBytes(cs.physicalBytes || 0, 1))}
          </span>
        </div>
        ${
          cs.sharedHardlinkBytes > 0
            ? `<div class="category-bento-shared mono tabular">${escapeHtml(t('list.sharedSub', { size: formatBytes(cs.sharedHardlinkBytes, 1) }))}</div>`
            : ''
        }
      </article>
    `;
  }).join('');

  // Top 6 Space Hogs with Tool SVG Badges & inline proportional bars
  const topHogs = [...items]
    .sort((a, b) => {
      const diff = (b.size?.reclaimableNowBytes || 0) - (a.size?.reclaimableNowBytes || 0);
      return diff !== 0 ? diff : (b.size?.physicalBytes || 0) - (a.size?.physicalBytes || 0);
    })
    .slice(0, 6);

  const maxHogBytes = Math.max(
    1,
    ...topHogs.map((it) => Math.max(it.size?.reclaimableNowBytes || 0, it.size?.physicalBytes || 0))
  );

  const hogsHtml = topHogs
    .map((item) => {
      const blocked = isItemBlocked(item);
      const checked = selectedIds.has(item.id);
      const status = item.safety?.status || 'allow';
      const reclaimBytes = item.size?.reclaimableNowBytes || 0;
      const physicalBytes = item.size?.physicalBytes || 0;
      const barValue = reclaimBytes > 0 ? reclaimBytes : physicalBytes;
      const barPct = Math.max(3, Math.min(100, Math.round((barValue / maxHogBytes) * 100)));
      const primarySize = formatBytes(barValue, 1);
      const isNonDirect = reclaimBytes === 0;
      const strat = normalizeStrategy(item.strategy);

      return `
        <div
          class="hog-row hog-row-bento cat-${escapeHtml(item.category)} ${checked ? 'is-selected' : ''} ${blocked ? 'is-blocked' : ''}"
          data-inspect-item="${escapeHtml(item.id)}"
        >
          <input
            type="checkbox"
            class="checkbox"
            data-toggle-item="${escapeHtml(item.id)}"
            ${checked ? 'checked' : ''}
            ${blocked ? 'disabled' : ''}
            aria-label="${escapeHtml(item.name)}"
          />
          ${getItemToolIcon(item)}
          <div class="hog-main">
            <div class="hog-title-line">
              <span class="hog-name">${escapeHtml(item.name)}</span>
              ${(item.tags || []).includes('mcp') ? `<span class="chip chip-mcp">MCP</span>` : ''}
              ${strat.kind === 'delegateCli' ? `<span class="chip chip-info mono">CLI</span>` : ''}
              ${item.size?.cowEstimated ? `<span class="chip chip-cow">CoW</span>` : ''}
            </div>
            <div class="hog-meta-line">
              <span class="hog-path mono" title="${escapeHtml(item.path)}">${escapeHtml(middleEllipsis(item.displayPath || item.path, 58))}</span>
              <span class="hog-inline-bar" aria-hidden="true">
                <span class="hog-inline-bar-fill" style="width:${barPct}%"></span>
              </span>
            </div>
          </div>
          <span class="chip risk-${escapeHtml(item.riskTier)}">${escapeHtml(riskShortLabel(item.riskTier))}</span>
          <button type="button" class="safety-chip safety-${escapeHtml(status)}" data-safety-popover="${escapeHtml(item.id)}">
            ${escapeHtml(t(`safety.${status}`))}
          </button>
          <div class="hog-size mono tabular">
            <div>${escapeHtml(primarySize)}</div>
            ${
              isNonDirect
                ? `<div class="size-secondary">${escapeHtml(t('list.advisorySub'))}</div>`
                : item.size?.sharedHardlinkBytes > 0
                ? `<div class="size-secondary">${escapeHtml(t('list.sharedSub', { size: formatBytes(item.size.sharedHardlinkBytes, 1) }))}</div>`
                : ''
            }
          </div>
        </div>
      `;
    })
    .join('');

  const previewLabel =
    selectedIds.size > 0
      ? t('dashboard.previewWithCount', { count: selectedIds.size })
      : t('selection.previewCleanup');

  container.innerHTML = `
    <div class="view-container dashboard-bento">
      ${renderAdvisoryStrip(state)}

      <!-- 12-Column Above-the-Fold Hero Bento -->
      <section class="hero-bento-grid" aria-label="${escapeHtml(t('dashboard.heroKicker'))}">
        <!-- Left 7 cols: Interactive SVG Donut Gauge + Hero KPI & Telemetry -->
        <div class="hero-card bento-hero-card anim-enter">
          <div class="bento-hero-main">
            ${renderDonutGauge(totals, catSummaryMap, items.length)}

            <div class="bento-hero-kpi">
              <div class="hero-kicker-row">
                <div class="hero-kicker">
                  ${renderIcon('sparkles', '', 13)}
                  <span>${escapeHtml(t('dashboard.heroKicker'))}</span>
                </div>
                <div class="hero-micro-badges">
                  ${
                    showCowBadge
                      ? `<span class="chip chip-cow" title="${escapeHtml(t('dashboard.cowTooltip'))}">${escapeHtml(t('dashboard.cowMicroBadge'))}</span>`
                      : ''
                  }
                  ${
                    hasSparse
                      ? `<span class="chip chip-info" title="${escapeHtml(t('dashboard.sparseNote'))}">${escapeHtml(t('dashboard.sparseMicroBadge'))}</span>`
                      : ''
                  }
                </div>
              </div>

              <div class="hero-value-row">
                <div class="hero-value tabular">
                  <span>${escapeHtml(heroSplit.value)}</span><span class="hero-value-unit">${escapeHtml(heroSplit.unit)}</span>
                </div>
              </div>

              <div class="hero-telemetry-grid">
                <div class="telemetry-cell" title="${escapeHtml(t('dashboard.sharedHardlinkHint'))}">
                  <span class="telemetry-label">${escapeHtml(t('dashboard.sharedHardlink'))}</span>
                  <span class="telemetry-val mono tabular">${escapeHtml(formatBytes(totals.sharedHardlinkBytes || 0, 1))}</span>
                </div>
                <div class="telemetry-cell">
                  <span class="telemetry-label">${escapeHtml(t('dashboard.physicalOnDisk'))}</span>
                  <span class="telemetry-val mono tabular">${escapeHtml(formatBytes(totals.physicalBytes || 0, 2))}</span>
                </div>
                <div class="telemetry-cell" title="${escapeHtml(t('dashboard.sparseNote'))}">
                  <span class="telemetry-label">${escapeHtml(t('dashboard.logicalApparent'))}</span>
                  <span class="telemetry-val mono tabular">${escapeHtml(formatBytes(totals.logicalBytes || 0, 2))}</span>
                </div>
                <div class="telemetry-cell">
                  <span class="telemetry-label">${escapeHtml(t('dashboard.totalFiles'))}</span>
                  <span class="telemetry-val mono tabular">${escapeHtml(formatCount(totals.fileCount || 0))}</span>
                </div>
              </div>

              <div class="hero-actions">
                <button type="button" class="btn btn-secondary btn-sm" data-action="select-safe">
                  <span class="btn-icon" aria-hidden="true">${renderIcon('shieldCheck', '', 14)}</span>
                  <span>${escapeHtml(t('selection.selectSafeT1'))}</span>
                </button>
                <button type="button" class="btn btn-primary btn-sm" data-action="open-preview" ${selectedIds.size === 0 ? 'disabled' : ''}>
                  <span>${escapeHtml(previewLabel)}</span>
                  <span class="btn-icon" aria-hidden="true">${renderIcon('chevronRight', '', 14)}</span>
                </button>
              </div>
            </div>
          </div>

          <div class="donut-legend-row" role="group" aria-label="${escapeHtml(t('dashboard.categoryShare'))}">
            ${donutLegendHtml}
          </div>
        </div>

        <!-- Right 5 cols: 2x2 Quick Cleanup Presets + Cumulative Savings Sparkline -->
        <div class="bento-right-stack">
          ${renderPresetsGrid(resolvedPresets)}
          ${renderSavingsSparklineCard(savingsStats)}
        </div>
      </section>

      <!-- 4-Category Bento Grid -->
      <section class="category-grid category-grid-4" aria-label="${escapeHtml(t('dashboard.categoryShare'))}">
        ${categoryCardsHtml}
      </section>

      <!-- Upgraded Top Space Hogs Card -->
      <section class="card hogs-card anim-enter stagger-5">
        <div class="card-header hogs-card-header">
          <div class="hogs-title-wrap">
            <h2 class="card-title">${escapeHtml(t('dashboard.topSpaceHogs'))}</h2>
            <span class="hogs-inspect-hint">${escapeHtml(t('dashboard.inspectHint'))}</span>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" data-action="view-all-list">
            <span>${escapeHtml(t('dashboard.seeAll', { count: items.length }))}</span>
            <span class="btn-icon" aria-hidden="true">${renderIcon('chevronRight', '', 13)}</span>
          </button>
        </div>
        <div class="hogs-list">
          ${hogsHtml}
        </div>
      </section>
    </div>
  `;

  bindDashboardEvents(container, callbacks, itemMap, presetMap);
}

// ============================================================================
// 6. EVENT WIRING (Donut Hover, Sparkline Hover, Advisories, Presets, Hogs)
// ============================================================================
function bindDonutInteractivity(container) {
  const donutWrap = container.querySelector('.hero-donut-wrap');
  const donutSvg = container.querySelector('.hero-donut-svg');
  const kickerEl = container.querySelector('#donut-center-kicker');
  const valueEl = container.querySelector('#donut-center-value');
  const subEl = container.querySelector('#donut-center-sub');
  if (!donutWrap || !donutSvg || !kickerEl || !valueEl || !subEl) return;

  const setActiveCategory = (el) => {
    const cat = el.getAttribute('data-donut-cat');
    const label = el.getAttribute('data-donut-label') || '';
    const val = el.getAttribute('data-donut-val') || '0';
    const unit = el.getAttribute('data-donut-unit') || 'B';
    const pct = el.getAttribute('data-donut-pct') || '0';

    donutSvg.classList.add('has-hover');
    container.querySelectorAll('[data-donut-cat]').forEach((node) => {
      node.classList.toggle('is-hovered', node.getAttribute('data-donut-cat') === cat);
    });

    kickerEl.textContent = label;
    valueEl.innerHTML = `<span class="donut-num">${escapeHtml(val)}</span><span class="donut-unit">${escapeHtml(unit)}</span>`;
    subEl.textContent = t('dashboard.donutShare', { pct });
  };

  const resetDonut = () => {
    donutSvg.classList.remove('has-hover');
    container.querySelectorAll('[data-donut-cat].is-hovered').forEach((node) => {
      node.classList.remove('is-hovered');
    });
    kickerEl.textContent = donutWrap.getAttribute('data-default-kicker') || '';
    const defVal = donutWrap.getAttribute('data-default-val') || '0';
    const defUnit = donutWrap.getAttribute('data-default-unit') || 'B';
    valueEl.innerHTML = `<span class="donut-num">${escapeHtml(defVal)}</span><span class="donut-unit">${escapeHtml(defUnit)}</span>`;
    subEl.textContent = donutWrap.getAttribute('data-default-sub') || '';
  };

  container.querySelectorAll('[data-donut-cat]').forEach((el) => {
    el.addEventListener('mouseenter', () => setActiveCategory(el));
    el.addEventListener('focus', () => setActiveCategory(el));
    el.addEventListener('mouseleave', resetDonut);
    el.addEventListener('blur', resetDonut);
    if (el.classList.contains('donut-arc')) {
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          el.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        }
      });
    }
  });
}

function bindSparklineInteractivity(container) {
  const wrap = container.querySelector('#savings-spark-wrap');
  const readoutEl = container.querySelector('#savings-hover-readout');
  const guideEl = container.querySelector('#spark-hover-guide');
  const dotEl = container.querySelector('#spark-dot-html');
  if (!wrap || !readoutEl) return;

  const defaultText = readoutEl.getAttribute('data-default-text') || '';

  const clearHover = () => {
    readoutEl.textContent = defaultText;
    readoutEl.classList.remove('is-active');
    guideEl?.classList.add('hidden');
    if (dotEl) {
      dotEl.classList.remove('is-hovered');
      dotEl.style.left = `${dotEl.getAttribute('data-default-xpct') || '100'}%`;
      dotEl.style.top = `${dotEl.getAttribute('data-default-ypct') || '50'}%`;
    }
  };

  wrap.querySelectorAll('.spark-hit[data-spark-idx]').forEach((rect) => {
    rect.addEventListener('mouseenter', () => {
      readoutEl.textContent = rect.getAttribute('data-spark-tip') || defaultText;
      readoutEl.classList.add('is-active');
      if (guideEl) {
        const x = rect.getAttribute('data-spark-x') || '0';
        guideEl.setAttribute('x1', x);
        guideEl.setAttribute('x2', x);
        guideEl.classList.remove('hidden');
      }
      if (dotEl) {
        dotEl.classList.add('is-hovered');
        dotEl.style.left = `${rect.getAttribute('data-spark-xpct') || '0'}%`;
        dotEl.style.top = `${rect.getAttribute('data-spark-ypct') || '0'}%`;
      }
    });
  });

  wrap.addEventListener('mouseleave', clearHover);
}

function bindDashboardEvents(container, callbacks, itemMap, presetMap) {
  bindDonutInteractivity(container);
  bindSparklineInteractivity(container);

  container.onclick = (e) => {
    // 1. Dismiss advisory pill
    const dismissBtn = e.target.closest('[data-dismiss-banner]');
    if (dismissBtn) {
      e.stopPropagation();
      const id = dismissBtn.getAttribute('data-dismiss-banner');
      const curState = getState();
      const next = new Set(curState.dismissedBanners);
      next.add(id);
      const nextExpanded = curState.expandedAdvisory === id ? null : curState.expandedAdvisory;
      setState({ dismissedBanners: next, expandedAdvisory: nextExpanded }, 'banner');
      return;
    }

    // 2. Toggle advisory detail card
    const toggleAdv = e.target.closest('[data-toggle-advisory]');
    if (toggleAdv) {
      const id = toggleAdv.getAttribute('data-toggle-advisory');
      const cur = getState().expandedAdvisory;
      setState({ expandedAdvisory: cur === id ? null : id }, 'banner');
      return;
    }

    // 3. Apply Quick Cleanup Preset
    const presetBtn = e.target.closest('[data-apply-preset]');
    if (presetBtn) {
      const presetId = presetBtn.getAttribute('data-apply-preset');
      const preset = presetMap.get(presetId);
      if (preset && typeof callbacks.applyPreset === 'function') {
        callbacks.applyPreset(preset);
      }
      return;
    }

    // 4. Safety Verdict Popover
    const safetyBtn = e.target.closest('[data-safety-popover]');
    if (safetyBtn) {
      e.stopPropagation();
      callbacks.showSafetyPopover(safetyBtn.getAttribute('data-safety-popover'), safetyBtn);
      return;
    }

    // 5. Category Drill-Down into Treemap
    const drillBtn = e.target.closest('[data-drill-cat]');
    if (drillBtn) {
      e.stopPropagation();
      callbacks.openTreemapCategory(drillBtn.getAttribute('data-drill-cat'));
      return;
    }

    // 6. Standard named actions
    const actionEl = e.target.closest('[data-action]');
    if (actionEl) {
      e.stopPropagation();
      const action = actionEl.getAttribute('data-action');
      if (action === 'start-scan') callbacks.runScan();
      else if (action === 'select-safe') callbacks.selectSafeT1();
      else if (action === 'open-preview') callbacks.openPreview();
      else if (action === 'open-fda') callbacks.openFdaSettings();
      else if (action === 'open-settings') callbacks.navigate('settings');
      else if (action === 'view-all-list') callbacks.openListWithCategory('all');
      return;
    }

    // 7. Checkbox inside Hog row — let onchange handle it without triggering inspect
    if (e.target.closest('input[data-toggle-item]')) {
      return;
    }

    // 8. Top Space Hog click-to-inspect
    const inspectRow = e.target.closest('[data-inspect-item]');
    if (inspectRow) {
      const itemId = inspectRow.getAttribute('data-inspect-item');
      const item = itemMap.get(itemId);
      if (item && typeof callbacks.inspectItem === 'function') {
        callbacks.inspectItem(item);
      }
      return;
    }

    // 9. Category filter click (Donut arc, Legend chip, or 4-Category Bento card)
    const filterCatEl = e.target.closest('[data-filter-cat]');
    if (filterCatEl && !e.target.closest('[data-drill-cat]')) {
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
