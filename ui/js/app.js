// AgentSweep Main Application Controller (zero-dependency ES modules, strict CSP compliant).
import { initI18n, setLanguage, applyStaticTranslations, t, formatSafetyReason } from './i18n.js';
import {
  escapeHtml,
  formatBytes,
  splitFormattedBytes,
  formatCount,
  formatDuration,
  formatRelativeTime,
  middleEllipsis
} from './format.js';
import { renderIcon } from './icons.js';
import {
  getState,
  setState,
  subscribe,
  computeSelectionMetrics,
  selectSafeT1Items,
  clearSelection,
  setSelectedIds,
  setFilters
} from './state.js';
import * as ipc from './ipc.js';
import { renderDashboard } from './views/dashboard.js';
import { renderTreemap, cleanupTreemapObservers } from './views/treemap.js';
import { renderList, cleanupListObservers } from './views/list.js';
import { renderPreviewDrawer } from './views/preview.js';
import { renderInspectorDrawer } from './views/inspector.js';
import {
  initCommandPalette,
  openCommandPalette,
  closeCommandPalette,
  toggleCommandPalette,
  isCommandPaletteOpen,
  resolveGlobalShortcut
} from './views/commandPalette.js';
import { renderSettings, renderHistory } from './views/settings.js';

const mediaDark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
const isMacPlatform =
  typeof navigator !== 'undefined' && /mac|darwin/i.test(navigator.platform || navigator.userAgent || '');
let popoverAnchor = null;

function hydrateShellIcons() {
  document.querySelectorAll('[data-shell-icon]').forEach((slot) => {
    const iconName = slot.getAttribute('data-shell-icon');
    if (iconName) {
      slot.innerHTML = renderIcon(iconName);
    }
  });
  const kbd = document.getElementById('cmdk-shortcut-kbd');
  if (kbd) {
    kbd.textContent = isMacPlatform ? '⌘K' : 'Ctrl K';
  }
}

function syncDrawerOpenState() {
  const state = getState();
  const previewEl = document.getElementById('preview-drawer');
  const inspectorEl = document.getElementById('inspector-drawer');
  const isPreviewOpen = Boolean(
    state.drawer?.open || (previewEl && !previewEl.classList.contains('hidden'))
  );
  const isInspectorOpen = Boolean(
    state.inspector?.open || (inspectorEl && !inspectorEl.classList.contains('hidden'))
  );
  document.body.classList.toggle('drawer-open', isPreviewOpen || isInspectorOpen);
}

function observeDrawerVisibility() {
  if (typeof MutationObserver === 'undefined') return;
  const targets = [
    document.getElementById('preview-drawer'),
    document.getElementById('inspector-drawer')
  ].filter(Boolean);
  if (targets.length === 0) return;

  const observer = new MutationObserver(() => {
    syncDrawerOpenState();
  });
  for (const el of targets) {
    observer.observe(el, { attributes: true, attributeFilter: ['class'] });
  }
}

function triggerCommandPalette() {
  const evt = new CustomEvent('agentsweep:open-cmdk', { cancelable: true });
  const notHandled = window.dispatchEvent(evt);
  if (notHandled) {
    // Graceful pre-Iter-7 fallback: jump to Cleanup List and focus search input
    if (getState().activeView !== 'list') {
      appCallbacks.navigate('list');
    }
    requestAnimationFrame(() => {
      const searchInput = document.getElementById('list-search-input');
      if (searchInput) {
        searchInput.focus();
        searchInput.select?.();
      }
    });
  }
}

// ============================================================================
// THEME & LANGUAGE RESOLUTION
// ============================================================================
function resolveTheme(preference) {
  if (preference === 'light' || preference === 'dark') return preference;
  return mediaDark && !mediaDark.matches ? 'light' : 'dark';
}

function applyTheme(preference) {
  const resolved = resolveTheme(preference);
  document.documentElement.setAttribute('data-theme', resolved);
  const sun = document.getElementById('theme-icon-sun');
  const moon = document.getElementById('theme-icon-moon');
  if (sun && moon) {
    sun.classList.toggle('hidden', resolved !== 'dark');
    moon.classList.toggle('hidden', resolved === 'dark');
  }
  setState({ resolvedTheme: resolved }, 'theme');
}

// ============================================================================
// TOASTS & SAFETY POPOVER
// ============================================================================
export function showToast(message, variant = 'info', durationMs = 3600) {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const iconByVariant = {
    success: 'checkCircle',
    warn: 'alertTriangle',
    error: 'xCircle',
    info: 'info'
  };
  const el = document.createElement('div');
  el.className = `toast toast-${variant}`;

  const iconWrap = document.createElement('span');
  iconWrap.className = 'toast-icon';
  iconWrap.setAttribute('aria-hidden', 'true');
  iconWrap.innerHTML = renderIcon(iconByVariant[variant] || 'info', '', 15);

  const textEl = document.createElement('span');
  textEl.className = 'toast-msg';
  textEl.textContent = message;

  el.appendChild(iconWrap);
  el.appendChild(textEl);

  const dismiss = () => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 180ms ease-out';
    setTimeout(() => el.remove(), 200);
  };
  el.addEventListener('click', dismiss);
  container.appendChild(el);
  setTimeout(dismiss, durationMs);
}

function hideSafetyPopover() {
  const pop = document.getElementById('popover-layer');
  if (pop) pop.classList.add('hidden');
  popoverAnchor = null;
}

function showSafetyPopover(itemId, anchorEl) {
  const pop = document.getElementById('popover-layer');
  const { scanReport } = getState();
  if (!pop || !scanReport) return;

  if (popoverAnchor === anchorEl && !pop.classList.contains('hidden')) {
    hideSafetyPopover();
    return;
  }

  const item = (scanReport.items || []).find((i) => i.id === itemId);
  if (!item) return;

  popoverAnchor = anchorEl;
  const status = item.safety?.status || 'allow';
  const reasons = item.safety?.reasons || [];

  const bodyHtml =
    reasons.length > 0
      ? `<ul class="reason-list">${reasons
          .map((r) => {
            const loc = formatSafetyReason(r);
            return `
          <li class="reason-item">
            <span class="reason-msg">${escapeHtml(loc.message)}</span>
            ${loc.detail ? `<span class="reason-detail">${escapeHtml(loc.detail)}</span>` : ''}
          </li>
        `;
          })
          .join('')}</ul>`
      : `<p class="popover-empty">${escapeHtml(t('safety.noReasons'))}</p>`;

  pop.innerHTML = `
    <div class="popover-header">
      <h4 class="popover-title popover-title-inline">${escapeHtml(t('safety.reasonsTitle'))}</h4>
      <span class="safety-chip safety-chip-static safety-${escapeHtml(status)}">${escapeHtml(t('safety.' + status))}</span>
    </div>
    ${bodyHtml}
  `;
  pop.classList.remove('hidden');

  const rect = anchorEl.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  let left = rect.left;
  let top = rect.bottom + 8;
  if (left + popRect.width > window.innerWidth - 12) {
    left = Math.max(12, window.innerWidth - popRect.width - 12);
  }
  if (top + popRect.height > window.innerHeight - 12) {
    top = Math.max(12, rect.top - popRect.height - 8);
  }
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;
}

// ============================================================================
// SHELL CHROME RENDERERS (Sidebar, Topbar, Progress Strip, Selection Bar)
// ============================================================================
function updateScanProgressDom(progress) {
  const strip = document.getElementById('scan-progress-bar');
  const titleEl = document.getElementById('scan-progress-title');
  const statsEl = document.getElementById('scan-progress-stats');
  const pathEl = document.getElementById('scan-progress-path');
  const liveBytesEl = document.getElementById('scan-live-bytes');
  const catChipsEl = document.getElementById('scan-cat-chips');
  if (!strip) return;

  const isScanning = getState().scanStatus === 'scanning';
  document.body.classList.toggle('is-scanning', isScanning);
  strip.classList.toggle('hidden', !isScanning);
  if (!isScanning) return;

  if (titleEl) titleEl.textContent = t('toolbar.scanning');
  if (statsEl) {
    statsEl.textContent = `${t('scan.entries', {
      count: formatCount(progress.scannedEntries || 0)
    })} · ${t('scan.found', { count: formatCount(progress.foundItems || 0) })}`;
  }
  if (pathEl) {
    pathEl.textContent = middleEllipsis(progress.currentPath || '', 58);
  }
  if (liveBytesEl) {
    const split = splitFormattedBytes(progress.foundReclaimableBytes || 0, 2);
    liveBytesEl.innerHTML = `<span class="scan-live-num">${escapeHtml(split.value)}</span><span class="scan-live-unit">${escapeHtml(split.unit)}</span>`;
  }
  if (catChipsEl) {
    const bc = progress.byCategory || {};
    const defs = [
      { key: 'agentData', labelKey: 'scan.radarCatAgent' },
      { key: 'projectBuilds', labelKey: 'scan.radarCatBuilds' },
      { key: 'toolCaches', labelKey: 'scan.radarCatCaches' },
      { key: 'modelsDocker', labelKey: 'scan.radarCatModels' }
    ];
    catChipsEl.innerHTML = defs
      .map((d) => {
        const slot = bc[d.key] || { count: 0, bytes: 0 };
        const activeCls = slot.count > 0 ? 'has-hits' : '';
        return `
          <span class="scan-cat-chip cat-${d.key} ${activeCls}">
            <span class="cat-dot"></span>
            <span>${escapeHtml(t(d.labelKey))}</span>
            <span class="scan-cat-count mono tabular">${slot.count}</span>
            ${slot.bytes > 0 ? `<span class="scan-cat-bytes mono tabular">${escapeHtml(formatBytes(slot.bytes, 1))}</span>` : ''}
          </span>
        `;
      })
      .join('');
  }
}

function renderShellChrome() {
  const state = getState();
  const {
    activeView,
    isMockMode,
    scanStatus,
    scanReport,
    selectedIds,
    config,
    doctor,
    history,
    resolvedLang
  } = state;

  // Demo badge
  const demoBadge = document.getElementById('demo-badge');
  if (demoBadge) {
    demoBadge.classList.toggle('hidden', !isMockMode);
    demoBadge.textContent = t('app.demoMode');
  }

  // Sidebar nav active state & badges
  document.querySelectorAll('#sidebar-nav .nav-item').forEach((btn) => {
    const view = btn.getAttribute('data-view');
    btn.classList.toggle('active', view === activeView);
  });

  const listBadge = document.getElementById('nav-badge-list');
  if (listBadge) {
    const count = scanReport?.items?.length || 0;
    listBadge.textContent = String(count);
    listBadge.classList.toggle('hidden', count === 0);
  }

  const histBadge = document.getElementById('nav-badge-history');
  if (histBadge) {
    const runIds = new Set((history || []).map((e) => e.runId));
    histBadge.textContent = String(runIds.size);
    histBadge.classList.toggle('hidden', runIds.size === 0);
  }

  // Sidebar primary 3-segment Disk Usage Bar (Used Non-Reclaimable / Reclaimable Emerald / Free)
  const diskCard = document.getElementById('sidebar-disk-card');
  if (diskCard) {
    const vol = doctor?.diskVolumes?.[0];
    if (vol && vol.totalBytes > 0) {
      const total = vol.totalBytes;
      const avail = Math.max(0, Math.min(total, vol.availableBytes || 0));
      const usedTotal = Math.max(0, total - avail);
      const reclaimRaw = Math.max(0, scanReport?.totals?.reclaimableNowBytes || 0);
      const reclaimable = Math.min(usedTotal, reclaimRaw);
      const nonReclaimUsed = Math.max(0, usedTotal - reclaimable);

      const usedTotalPct = Math.min(100, Math.round((usedTotal / total) * 100));
      let reclaimPct = (reclaimable / total) * 100;
      if (reclaimable > 0 && reclaimPct < 2) reclaimPct = 2;
      let nonReclaimPct = (nonReclaimUsed / total) * 100;
      if (nonReclaimPct + reclaimPct > 100) {
        nonReclaimPct = Math.max(0, 100 - reclaimPct);
      }

      diskCard.classList.remove('hidden');
      diskCard.innerHTML = `
        <div class="disk-widget-row">
          <span class="disk-widget-name" title="${escapeHtml(vol.mountPoint)}">
            ${renderIcon('hardDrive', '', 13)}
            <span>${escapeHtml(vol.name || vol.mountPoint)}</span>
          </span>
          <span class="disk-widget-free mono tabular">${usedTotalPct}%</span>
        </div>
        <div class="disk-bar" role="img" aria-label="${escapeHtml(
          `${t('sidebar.diskUsed')} ${formatBytes(nonReclaimUsed)}, ${t('sidebar.diskReclaimable')} ${formatBytes(reclaimable)}, ${t('sidebar.diskFree')} ${formatBytes(avail)}`
        )}">
          <div class="disk-seg-used" style="width:${nonReclaimPct.toFixed(2)}%"></div>
          ${
            reclaimable > 0
              ? `<div class="disk-seg-reclaimable" style="width:${reclaimPct.toFixed(2)}%"></div>`
              : ''
          }
        </div>
        ${
          reclaimable > 0
            ? `<div class="disk-widget-reclaim">
                <span class="disk-reclaim-pill">
                  <span class="disk-reclaim-dot" aria-hidden="true"></span>
                  <span>${escapeHtml(t('sidebar.diskReclaimableSummary', { size: formatBytes(reclaimable, 1) }))}</span>
                </span>
              </div>`
            : ''
        }
        <div class="disk-widget-sub mono tabular">${escapeHtml(
          t('settings.volumeFree', {
            avail: formatBytes(avail),
            total: formatBytes(total)
          })
        )}</div>
        <div class="disk-legend-mini">
          <span class="disk-legend-dot"><i class="dot-used"></i>${escapeHtml(t('sidebar.diskUsed'))}</span>
          <span class="disk-legend-dot"><i class="dot-reclaim"></i>${escapeHtml(t('sidebar.diskReclaimable'))}</span>
          <span class="disk-legend-dot"><i class="dot-free"></i>${escapeHtml(t('sidebar.diskFree'))}</span>
        </div>
      `;
    } else {
      diskCard.classList.add('hidden');
    }
  }

  // Topbar primary scan button (right side CTA)
  const scanBtn = document.getElementById('btn-scan-action');
  const scanIcon = document.getElementById('btn-scan-icon');
  const scanLabel = document.getElementById('btn-scan-label');
  if (scanBtn && scanLabel) {
    if (scanStatus === 'scanning') {
      scanBtn.className = 'btn btn-danger-outline btn-scan';
      scanLabel.textContent = t('toolbar.cancel');
      if (scanIcon) scanIcon.innerHTML = renderIcon('stop', '', 14);
    } else {
      scanBtn.className = 'btn btn-primary btn-scan';
      scanLabel.textContent = scanReport ? t('toolbar.rescan') : t('toolbar.scan');
      if (scanIcon) scanIcon.innerHTML = renderIcon(scanReport ? 'rescan' : 'scan', '', 14);
    }
  }

  // Command Palette trigger accessibility label
  const cmdkBtn = document.getElementById('btn-command-palette');
  if (cmdkBtn) {
    const aria = t('toolbar.cmdkAria');
    cmdkBtn.setAttribute('aria-label', aria);
    cmdkBtn.title = `${aria} (${isMacPlatform ? '⌘K' : 'Ctrl+K'})`;
  }

  // View title & last scan metadata
  const viewTitle = document.getElementById('view-title');
  if (viewTitle) {
    viewTitle.textContent = t(`nav.${activeView}`);
  }
  const metaEl = document.getElementById('last-scan-meta');
  if (metaEl) {
    if (scanReport?.completedAt) {
      metaEl.textContent = t('toolbar.lastScan', {
        time: formatRelativeTime(scanReport.completedAt),
        duration: formatDuration(scanReport.durationMs || 0)
      });
    } else {
      metaEl.textContent = t('toolbar.notScannedYet');
    }
  }

  // Active-days pill
  const daysText = document.getElementById('pill-active-days-text');
  if (daysText) {
    daysText.textContent = t('toolbar.activeDaysPill', {
      days: config.activeDaysThreshold ?? 7
    });
  }

  // Doctor status pill (with singular/plural Advisory handling)
  const docPill = document.getElementById('pill-doctor');
  const docText = document.getElementById('pill-doctor-text');
  if (docPill && docText) {
    if (!doctor) {
      docPill.className = 'toolbar-pill';
      docText.textContent = t('toolbar.doctorChecking');
    } else {
      const warnCount = (doctor.notices || []).filter((n) => n.severity === 'warn').length;
      docPill.className = `toolbar-pill ${warnCount > 0 ? 'status-warn' : 'status-ok'}`;
      docText.textContent =
        warnCount === 0
          ? t('toolbar.doctorOk')
          : warnCount === 1
          ? t('toolbar.doctorWarnOne')
          : t('toolbar.doctorWarn', { count: warnCount });
    }
  }

  // Language toggle buttons
  document.getElementById('lang-zh')?.classList.toggle('active', resolvedLang === 'zh-CN');
  document.getElementById('lang-en')?.classList.toggle('active', resolvedLang === 'en');

  // Theme toggle title
  const themeBtn = document.getElementById('btn-theme-toggle');
  if (themeBtn) themeBtn.title = t('toolbar.toggleTheme');

  // Live scan progress bar
  updateScanProgressDom(state.scanProgress);

  // Viewport bottom clearance on List / Treemap so floating Selection Dock never overlaps content
  const viewportEl = document.getElementById('viewport');
  const isDockView = activeView === 'treemap' || activeView === 'list';
  if (viewportEl) {
    viewportEl.classList.toggle('has-dock-space', isDockView);
  }

  // Centered Floating Glass Selection Dock (automatically hidden on Overview!)
  const selBar = document.getElementById('selection-bar');
  if (selBar) {
    const showBar = Boolean(scanReport && isDockView && selectedIds.size > 0);
    selBar.classList.toggle('is-visible', showBar);
    selBar.setAttribute('aria-hidden', showBar ? 'false' : 'true');

    if (showBar) {
      const metrics = computeSelectionMetrics(scanReport, selectedIds);
      const selCount = document.getElementById('sel-count');
      const selReclaim = document.getElementById('sel-reclaimable');
      const selShared = document.getElementById('sel-shared-note');
      if (selCount) selCount.textContent = String(metrics.count);
      if (selReclaim) selReclaim.textContent = formatBytes(metrics.reclaimableBytes, 2);
      if (selShared) {
        if (metrics.sharedBytes > 0) {
          selShared.classList.remove('hidden');
          selShared.textContent = t('selection.sharedNote', {
            size: formatBytes(metrics.sharedBytes)
          });
        } else {
          selShared.classList.add('hidden');
        }
      }
    }
  }

  syncDrawerOpenState();
}

// ============================================================================
// VIEW ROUTING & CALLBACKS
// ============================================================================
function renderActiveView() {
  const viewport = document.getElementById('viewport');
  if (!viewport) return;
  const { activeView } = getState();

  if (activeView !== 'treemap') {
    cleanupTreemapObservers();
  }
  if (activeView !== 'list') {
    cleanupListObservers();
  }
  hideSafetyPopover();

  if (activeView === 'overview') {
    renderDashboard(viewport, appCallbacks);
  } else if (activeView === 'treemap') {
    renderTreemap(viewport, appCallbacks);
  } else if (activeView === 'list') {
    renderList(viewport, appCallbacks);
  } else if (activeView === 'history') {
    renderHistory(viewport, appCallbacks);
  } else if (activeView === 'settings') {
    renderSettings(viewport, appCallbacks);
  }
}

async function runScan() {
  const state = getState();
  if (state.scanStatus === 'scanning') {
    try {
      await ipc.cancelScan();
    } catch (err) {
      console.error('cancel_scan failed:', err);
    }
    setState({ scanStatus: state.scanReport ? 'ready' : 'idle' }, 'scan-cancel');
    showToast(t('scan.cancelledToast'), 'warn');
    return;
  }

  setState(
    {
      scanStatus: 'scanning',
      scanProgress: {
        scanId: '',
        scannedEntries: 0,
        foundItems: 0,
        currentPath: '',
        skippedPermissions: 0,
        foundReclaimableBytes: 0,
        foundPhysicalBytes: 0,
        byCategory: {
          agentData: { count: 0, bytes: 0 },
          projectBuilds: { count: 0, bytes: 0 },
          toolCaches: { count: 0, bytes: 0 },
          modelsDocker: { count: 0, bytes: 0 }
        }
      }
    },
    'scan-start'
  );

  try {
    const cfg = getState().config;
    const options = {
      categories: cfg.enabledCategories,
      roots: cfg.scanRoots,
      activeDays: cfg.activeDaysThreshold
    };

    const report = await ipc.startScan({
      options,
      onEvent: (evt) => {
        if (evt.event === 'itemFound' && evt.item) {
          const cur = getState().scanProgress;
          const item = evt.item;
          const cat = item.category || 'toolCaches';
          const reclaim = item.size?.reclaimableNowBytes || 0;
          const physical = item.size?.physicalBytes || 0;
          const prevSlot = cur.byCategory?.[cat] || { count: 0, bytes: 0 };
          const nextByCategory = {
            ...(cur.byCategory || {}),
            [cat]: {
              count: prevSlot.count + 1,
              bytes: prevSlot.bytes + (reclaim > 0 ? reclaim : physical)
            }
          };
          const next = {
            ...cur,
            foundItems: Math.max(cur.foundItems || 0, Object.values(nextByCategory).reduce((a, b) => a + b.count, 0)),
            foundReclaimableBytes: (cur.foundReclaimableBytes || 0) + reclaim,
            foundPhysicalBytes: (cur.foundPhysicalBytes || 0) + physical,
            currentPath: item.displayPath || item.path || cur.currentPath,
            byCategory: nextByCategory
          };
          getState().scanProgress = next;
          updateScanProgressDom(next);
        } else if (evt.event === 'progress') {
          const cur = getState().scanProgress;
          const next = {
            ...cur,
            scannedEntries: Math.max(cur.scannedEntries || 0, evt.scannedEntries || 0),
            foundItems: Math.max(cur.foundItems || 0, evt.foundItems || 0),
            currentPath: evt.currentPath || cur.currentPath,
            foundReclaimableBytes:
              evt.foundReclaimableBytes !== null && evt.foundReclaimableBytes !== undefined
                ? Math.max(cur.foundReclaimableBytes || 0, evt.foundReclaimableBytes)
                : cur.foundReclaimableBytes || 0,
            foundPhysicalBytes:
              evt.foundPhysicalBytes !== null && evt.foundPhysicalBytes !== undefined
                ? Math.max(cur.foundPhysicalBytes || 0, evt.foundPhysicalBytes)
                : cur.foundPhysicalBytes || 0
          };
          getState().scanProgress = next;
          updateScanProgressDom(next);
        } else if (evt.event === 'permissionSkipped') {
          getState().scanProgress.skippedPermissions += 1;
        }
      }
    });

    // Auto-select default-safe items on first scan cleanly
    const defaultSelected = new Set(
      (report.items || [])
        .filter((i) => i.selectedByDefault && i.safety?.status !== 'block')
        .map((i) => i.id)
    );

    setState(
      {
        scanStatus: 'ready',
        scanReport: report,
        selectedIds: defaultSelected,
        presets: ipc.computePresetsFromItems(report.items || [])
      },
      'scan-complete'
    );

    refreshPresets(report.items || []);

    showToast(
      t('scan.completedToast', {
        count: (report.items || []).length,
        size: formatBytes(report.totals?.reclaimableNowBytes || 0)
      }),
      'success'
    );
  } catch (err) {
    const msg = err?.message || String(err);
    const wasCancelled = /cancel/i.test(msg);
    setState({ scanStatus: getState().scanReport ? 'ready' : 'idle' }, 'scan-error');
    if (!wasCancelled) {
      showToast(t('scan.failedToast', { error: msg }), 'error', 5000);
    }
  }
}

async function openPreview(mode = 'trash') {
  const { selectedIds } = getState();
  const ids = Array.from(selectedIds);
  if (ids.length === 0) return;

  setState(
    {
      inspector: {
        ...getState().inspector,
        open: false
      },
      drawer: {
        open: true,
        mode,
        loading: true,
        executing: false,
        plan: null,
        executionReport: null,
        error: null,
        permanentChecked: false,
        permanentPhrase: ''
      }
    },
    'drawer'
  );

  try {
    const plan = await ipc.buildPlan({ itemIds: ids, mode });
    setState(
      {
        drawer: {
          ...getState().drawer,
          loading: false,
          plan,
          error: null
        }
      },
      'drawer'
    );
  } catch (err) {
    setState(
      {
        drawer: {
          ...getState().drawer,
          loading: false,
          error: err?.message || String(err)
        }
      },
      'drawer'
    );
  }
}

function closePreview() {
  setState(
    {
      drawer: {
        ...getState().drawer,
        open: false,
        executing: false
      }
    },
    'drawer'
  );
}

let inspectorReqSeq = 0;

async function openInspector(itemOrId) {
  const state = getState();
  const item =
    typeof itemOrId === 'string'
      ? (state.scanReport?.items || []).find((i) => i.id === itemOrId)
      : itemOrId;
  if (!item) return;

  const reqSeq = ++inspectorReqSeq;
  hideSafetyPopover();

  setState(
    {
      drawer: state.drawer.executing ? state.drawer : { ...state.drawer, open: false },
      inspector: {
        open: true,
        itemId: item.id,
        loading: true,
        children: null,
        error: null
      }
    },
    'inspector'
  );

  try {
    const children = await ipc.inspectItemChildren({ path: item.path, limit: 12 });
    if (reqSeq !== inspectorReqSeq) return;
    const cur = getState().inspector;
    if (!cur.open || cur.itemId !== item.id) return;
    setState(
      {
        inspector: {
          ...cur,
          loading: false,
          children,
          error: null
        }
      },
      'inspector'
    );
  } catch (err) {
    if (reqSeq !== inspectorReqSeq) return;
    const cur = getState().inspector;
    if (!cur.open || cur.itemId !== item.id) return;
    setState(
      {
        inspector: {
          ...cur,
          loading: false,
          children: null,
          error: err?.message || String(err)
        }
      },
      'inspector'
    );
  }
}

function closeInspector() {
  inspectorReqSeq += 1;
  setState(
    {
      inspector: {
        ...getState().inspector,
        open: false,
        loading: false
      }
    },
    'inspector'
  );
}

async function executeCurrentPlan() {
  const { drawer } = getState();
  if (!drawer.plan || drawer.executing) return;
  const confirmPermanent = drawer.mode === 'permanent';

  setState(
    {
      drawer: { ...drawer, executing: true }
    },
    'drawer'
  );

  try {
    const report = await ipc.executePlan({
      planId: drawer.plan.planId,
      confirmPermanent
    });

    // Clear succeeded items from current selection and remove them from current report view
    const succeededIds = new Set(
      (report.results || [])
        .filter((r) => r.status === 'trashed' || r.status === 'deleted' || r.status === 'delegated')
        .map((r) => r.itemId)
    );

    const nextSel = new Set(getState().selectedIds);
    for (const id of succeededIds) nextSel.delete(id);

    const curReport = getState().scanReport;
    let nextReport = curReport;
    if (curReport && succeededIds.size > 0) {
      const remaining = curReport.items.filter((i) => !succeededIds.has(i.id));
      nextReport = recomputeLocalTotals(curReport, remaining);
    }

    setState(
      {
        scanReport: nextReport,
        selectedIds: nextSel,
        presets: ipc.computePresetsFromItems(nextReport?.items || []),
        drawer: {
          ...getState().drawer,
          executing: false,
          executionReport: report
        }
      },
      'execution-complete'
    );

    await Promise.all([refreshHistory(), refreshSavingsStats(), refreshPresets(nextReport?.items || [])]);
  } catch (err) {
    setState(
      {
        drawer: { ...getState().drawer, executing: false }
      },
      'drawer'
    );
    showToast(t('preview.execError', { error: err?.message || String(err) }), 'error', 5000);
  }
}

function recomputeLocalTotals(baseReport, items) {
  const totals = {
    physicalBytes: 0,
    logicalBytes: 0,
    reclaimableNowBytes: 0,
    sharedHardlinkBytes: 0,
    cowEstimated: false,
    fileCount: 0
  };
  const catMap = new Map();
  for (const c of baseReport.categories || []) {
    catMap.set(c.category, {
      category: c.category,
      itemCount: 0,
      physicalBytes: 0,
      reclaimableNowBytes: 0,
      sharedHardlinkBytes: 0
    });
  }
  for (const item of items) {
    const s = item.size || {};
    totals.physicalBytes += s.physicalBytes || 0;
    totals.logicalBytes += s.logicalBytes || 0;
    totals.reclaimableNowBytes += s.reclaimableNowBytes || 0;
    totals.sharedHardlinkBytes += s.sharedHardlinkBytes || 0;
    totals.fileCount += s.fileCount || 0;
    if (s.cowEstimated) totals.cowEstimated = true;
    const cs = catMap.get(item.category);
    if (cs) {
      cs.itemCount += 1;
      cs.physicalBytes += s.physicalBytes || 0;
      cs.reclaimableNowBytes += s.reclaimableNowBytes || 0;
      cs.sharedHardlinkBytes += s.sharedHardlinkBytes || 0;
    }
  }
  return {
    ...baseReport,
    totals,
    categories: Array.from(catMap.values()),
    items
  };
}

async function refreshDoctor() {
  try {
    const doctor = await ipc.runDoctor();
    setState({ doctor }, 'doctor');
  } catch (err) {
    console.error('run_doctor failed:', err);
  }
}

async function refreshHistory() {
  try {
    const history = await ipc.getHistory({ limit: 200 });
    setState({ history: Array.isArray(history) ? history : [] }, 'history');
  } catch (err) {
    console.error('get_history failed:', err);
  }
}

async function refreshSavingsStats() {
  try {
    const savingsStats = await ipc.getSavingsStats();
    setState({ savingsStats }, 'savings');
  } catch (err) {
    console.error('get_savings_stats failed:', err);
  }
}

async function refreshPresets(items = null) {
  const sourceItems = items ?? getState().scanReport?.items ?? [];
  try {
    const presets = await ipc.getPresets(sourceItems);
    setState({ presets: Array.isArray(presets) ? presets : [] }, 'presets');
  } catch (err) {
    console.error('get_presets failed:', err);
  }
}

async function updateConfig(patch) {
  const merged = { ...getState().config, ...patch };
  try {
    const saved = await ipc.saveConfig({ config: merged });
    setState({ config: saved }, 'config');
    showToast(t('settings.savedToast'), 'success', 2200);
  } catch (err) {
    showToast(t('settings.saveFailedToast', { error: err?.message || String(err) }), 'error');
  }
}

async function changeLanguage(langPref) {
  const resolved = await setLanguage(langPref);
  const merged = { ...getState().config, language: langPref };
  try {
    const saved = await ipc.saveConfig({ config: merged });
    setState({ config: saved, resolvedLang: resolved }, 'language');
  } catch {
    setState({ config: merged, resolvedLang: resolved }, 'language');
  }
}

async function changeTheme(themePref) {
  applyTheme(themePref);
  const merged = { ...getState().config, theme: themePref };
  try {
    const saved = await ipc.saveConfig({ config: merged });
    setState({ config: saved }, 'config');
  } catch {
    setState({ config: merged }, 'config');
  }
}

const appCallbacks = {
  navigate(view) {
    setState({ activeView: view }, 'nav');
    if (view === 'history') refreshHistory();
  },
  openListWithCategory(cat) {
    setFilters({ category: cat });
    setState({ activeView: 'list' }, 'nav');
  },
  openTreemapCategory(cat) {
    setState(
      {
        treemap: { ...getState().treemap, drillCategory: cat },
        activeView: 'treemap'
      },
      'nav'
    );
  },
  runScan,
  selectSafeT1(category = null) {
    const res = selectSafeT1Items(category);
    showToast(
      t('selection.selectedSafeToast', { count: res.count, size: formatBytes(res.bytes) }),
      'info'
    );
  },
  applyPreset(preset) {
    if (!preset) return;
    const ids = Array.isArray(preset.itemIds) ? preset.itemIds : [];
    const selectedCount = ids.length > 0 ? setSelectedIds(ids) : 0;
    if (selectedCount > 0) {
      openPreview('trash');
      return;
    }
    const targetCat = preset.categoryFilter || 'all';
    setFilters({ category: targetCat, query: '' });
    setState({ activeView: 'list' }, 'nav');
    showToast(t('dashboard.presetEmptyToast'), 'info');
  },
  inspectItem(item) {
    if (!item) return;
    const evt = new CustomEvent('agentsweep:inspect-item', {
      detail: { item, itemId: item.id },
      cancelable: true
    });
    const notHandled = window.dispatchEvent(evt);
    if (notHandled) {
      openInspector(item);
    }
  },
  closeInspector,
  openPreview() {
    openPreview('trash');
  },
  rebuildPlan(mode) {
    openPreview(mode);
  },
  closePreview,
  executeCurrentPlan,
  showSafetyPopover,
  showToast,
  async revealPath(path) {
    try {
      await ipc.revealInOs({ path });
      if (getState().isMockMode) {
        showToast(`Reveal: ${middleEllipsis(path, 50)}`, 'info');
      }
    } catch (err) {
      showToast(t('list.revealFailed', { error: err?.message || String(err) }), 'error');
    }
  },
  async addWhitelist(path) {
    try {
      const saved = await ipc.addWhitelistPath({ path });
      const curReport = getState().scanReport;
      const nextSel = new Set(getState().selectedIds);
      let nextReport = curReport;

      if (curReport) {
        const updatedItems = curReport.items.map((item) => {
          if (item.path === path || item.path.startsWith(path + '/')) {
            nextSel.delete(item.id);
            return {
              ...item,
              safety: {
                status: 'block',
                reasons: [
                  {
                    code: 'whitelisted_path',
                    message: t('list.whitelistedToast', { path }),
                    detail: path
                  }
                ]
              },
              size: { ...item.size, reclaimableNowBytes: 0 },
              selectedByDefault: false
            };
          }
          return item;
        });
        nextReport = recomputeLocalTotals(curReport, updatedItems);
      }

      setState(
        {
          config: saved,
          scanReport: nextReport,
          selectedIds: nextSel,
          presets: ipc.computePresetsFromItems(nextReport?.items || [])
        },
        'whitelist'
      );
      showToast(t('list.whitelistedToast', { path: middleEllipsis(path, 48) }), 'success');
    } catch (err) {
      showToast(t('settings.saveFailedToast', { error: err?.message || String(err) }), 'error');
    }
  },
  async openFdaSettings() {
    try {
      await ipc.openMacosFdaSettings();
      if (getState().isMockMode) {
        showToast('System Settings → Privacy & Security → Full Disk Access', 'info');
      }
    } catch (err) {
      showToast(err?.message || String(err), 'error');
    }
  },
  async pickDir() {
    try {
      return await ipc.pickDirectory();
    } catch (err) {
      showToast(err?.message || String(err), 'error');
      return null;
    }
  },
  updateConfig,
  changeLanguage,
  changeTheme,
  refreshDoctor,
  refreshHistory,
  async undoRun(runId) {
    try {
      const res = await ipc.undoRun({ runId });
      showToast(
        t('history.undoDoneToast', {
          restored: res.restoredCount ?? 0,
          failed: res.failedCount ?? 0
        }),
        res.failedCount > 0 ? 'warn' : 'success',
        4500
      );
      if (Array.isArray(res.messages) && res.messages.length > 0 && res.failedCount > 0) {
        showToast(res.messages[0], 'info', 5500);
      }
      await Promise.all([refreshHistory(), refreshSavingsStats()]);
    } catch (err) {
      showToast(t('history.undoFailedToast', { error: err?.message || String(err) }), 'error');
      await refreshHistory();
    }
  }
};

// ============================================================================
// GLOBAL EVENT WIRING & BOOTSTRAP
// ============================================================================
function bindGlobalChrome() {
  document.getElementById('sidebar-nav')?.addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-item[data-view]');
    if (!btn) return;
    appCallbacks.navigate(btn.getAttribute('data-view'));
  });

  document.getElementById('btn-scan-action')?.addEventListener('click', () => {
    runScan();
  });

  document.getElementById('btn-scan-radar-cancel')?.addEventListener('click', () => {
    if (getState().scanStatus === 'scanning') {
      runScan();
    }
  });

  document.getElementById('btn-command-palette')?.addEventListener('click', () => {
    triggerCommandPalette();
  });

  document.getElementById('pill-active-days')?.addEventListener('click', () => {
    appCallbacks.navigate('settings');
  });

  document.getElementById('pill-doctor')?.addEventListener('click', () => {
    appCallbacks.navigate('settings');
  });

  document.getElementById('lang-zh')?.addEventListener('click', () => changeLanguage('zh-CN'));
  document.getElementById('lang-en')?.addEventListener('click', () => changeLanguage('en'));

  document.getElementById('btn-theme-toggle')?.addEventListener('click', () => {
    const next = getState().resolvedTheme === 'dark' ? 'light' : 'dark';
    changeTheme(next);
  });

  document.getElementById('btn-select-safe')?.addEventListener('click', () => {
    appCallbacks.selectSafeT1();
  });

  document.getElementById('btn-clear-selection')?.addEventListener('click', () => {
    clearSelection();
  });

  document.getElementById('btn-preview-cleanup')?.addEventListener('click', () => {
    openPreview('trash');
  });

  document.getElementById('drawer-backdrop')?.addEventListener('click', () => {
    const st = getState();
    if (st.inspector?.open) {
      closeInspector();
    }
    if (st.drawer?.open && !st.drawer.executing) {
      closePreview();
    }
  });

  window.addEventListener('agentsweep:inspect-item', (e) => {
    const target = e.detail?.item || e.detail?.itemId;
    if (target) {
      e.preventDefault();
      openInspector(target);
    }
  });

  document.addEventListener('click', (e) => {
    const pop = document.getElementById('popover-layer');
    if (!pop || pop.classList.contains('hidden')) return;
    if (!pop.contains(e.target) && !e.target.closest('[data-safety-popover]')) {
      hideSafetyPopover();
    }
  });

  document.addEventListener('keydown', (e) => {
    const st = getState();
    const activeEl = document.activeElement;
    const tag = activeEl?.tagName;
    const inEditable = Boolean(
      tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || activeEl?.isContentEditable
    );
    const pop = document.getElementById('popover-layer');
    const popoverOpen = Boolean(pop && !pop.classList.contains('hidden'));

    const match = resolveGlobalShortcut(e, {
      isMockMode: st.isMockMode,
      activeView: st.activeView,
      paletteOpen: isCommandPaletteOpen(),
      popoverOpen,
      inspectorOpen: Boolean(st.inspector?.open),
      drawerOpen: Boolean(st.drawer?.open),
      drawerExecuting: Boolean(st.drawer?.executing),
      inEditable
    });
    if (!match) return;

    e.preventDefault();
    switch (match.action) {
      case 'toggle-palette':
        toggleCommandPalette();
        break;
      case 'open-palette':
        openCommandPalette();
        break;
      case 'close-palette':
        closeCommandPalette(true);
        break;
      case 'close-popover':
        hideSafetyPopover();
        break;
      case 'close-inspector':
        closeInspector();
        break;
      case 'close-drawer':
        closePreview();
        break;
      case 'run-scan':
        runScan();
        break;
      case 'navigate':
        appCallbacks.navigate(match.view);
        break;
      case 'focus-list-search': {
        const searchInput = document.getElementById('list-search-input');
        searchInput?.focus();
        searchInput?.select?.();
        break;
      }
      default:
        break;
    }
  });

  mediaDark?.addEventListener('change', () => {
    if (getState().config.theme === 'system') {
      applyTheme('system');
    }
  });
}

async function bootstrap() {
  hydrateShellIcons();
  observeDrawerVisibility();

  const mockMode = !ipc.isTauriRuntime();
  if (isMacPlatform && !mockMode && document.documentElement.dataset.titlebar === 'overlay') {
    document.documentElement.classList.add('platform-macos');
  }
  setState({ isMockMode: mockMode }, 'init');

  let config = getState().config;
  try {
    config = await ipc.getConfig();
  } catch (err) {
    console.warn('get_config fallback:', err);
  }

  const resolvedLang = await initI18n(config.language || 'auto');
  applyStaticTranslations();
  applyTheme(config.theme || 'system');

  setState({ config, resolvedLang }, 'boot');
  initCommandPalette(appCallbacks);
  bindGlobalChrome();

  subscribe((_, reason) => {
    renderShellChrome();
    if (reason === 'drawer') {
      renderPreviewDrawer(appCallbacks);
      renderInspectorDrawer(appCallbacks);
      syncDrawerOpenState();
      return;
    }
    if (reason === 'inspector') {
      renderPreviewDrawer(appCallbacks);
      renderInspectorDrawer(appCallbacks);
      syncDrawerOpenState();
      return;
    }
    if (reason === 'language') {
      applyStaticTranslations();
    }
    renderActiveView();
    if (getState().drawer.open) {
      renderPreviewDrawer(appCallbacks);
    }
    if (getState().inspector.open) {
      renderInspectorDrawer(appCallbacks);
    }
    syncDrawerOpenState();
  });

  renderShellChrome();
  renderActiveView();

  try {
    await ipc.onTrayQuickScan(() => {
      if (getState().scanStatus !== 'scanning') {
        runScan();
      }
    });
  } catch (err) {
    console.warn('tray-quick-scan listener failed:', err);
  }

  await Promise.all([refreshDoctor(), refreshHistory(), refreshSavingsStats()]);

  // Auto-populate browser Mock Mode preview so all views are immediately interactive.
  if (mockMode) {
    await runScan();
  }
}

bootstrap();
