// AgentSweep Main Application Controller (zero-dependency ES modules, strict CSP compliant).
import { initI18n, setLanguage, applyStaticTranslations, t, formatSafetyReason } from './i18n.js';
import {
  escapeHtml,
  formatBytes,
  formatCount,
  formatDuration,
  formatRelativeTime,
  middleEllipsis
} from './format.js';
import {
  getState,
  setState,
  subscribe,
  computeSelectionMetrics,
  selectSafeT1Items,
  clearSelection,
  setFilters
} from './state.js';
import * as ipc from './ipc.js';
import { renderDashboard } from './views/dashboard.js';
import { renderTreemap, cleanupTreemapObservers } from './views/treemap.js';
import { renderList } from './views/list.js';
import { renderPreviewDrawer } from './views/preview.js';
import { renderSettings, renderHistory } from './views/settings.js';

const mediaDark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
let popoverAnchor = null;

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
  const el = document.createElement('div');
  el.className = `toast toast-${variant}`;
  el.textContent = message;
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
      : `<p style="margin:0;font-size:12px;color:var(--text-secondary)">${escapeHtml(t('safety.noReasons'))}</p>`;

  pop.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:8px">
      <h4 class="popover-title" style="margin:0">${escapeHtml(t('safety.reasonsTitle'))}</h4>
      <span class="safety-chip safety-${escapeHtml(status)}" style="pointer-events:none">${escapeHtml(t('safety.' + status))}</span>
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
  if (!strip) return;

  const isScanning = getState().scanStatus === 'scanning';
  strip.classList.toggle('hidden', !isScanning);
  if (!isScanning) return;

  if (titleEl) titleEl.textContent = t('toolbar.scanning');
  if (statsEl) {
    statsEl.textContent = `${t('scan.entries', {
      count: formatCount(progress.scannedEntries || 0)
    })} · ${t('scan.found', { count: formatCount(progress.foundItems || 0) })}`;
  }
  if (pathEl) {
    pathEl.textContent = middleEllipsis(progress.currentPath || '', 64);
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

  // Sidebar primary disk widget
  const diskCard = document.getElementById('sidebar-disk-card');
  if (diskCard) {
    const vol = doctor?.diskVolumes?.[0];
    if (vol && vol.totalBytes > 0) {
      const used = Math.max(0, vol.totalBytes - vol.availableBytes);
      const pct = Math.min(100, Math.round((used / vol.totalBytes) * 100));
      diskCard.classList.remove('hidden');
      diskCard.innerHTML = `
        <div class="disk-widget-row">
          <span class="disk-widget-name" title="${escapeHtml(vol.mountPoint)}">${escapeHtml(vol.name || vol.mountPoint)}</span>
          <span class="disk-widget-free mono">${pct}%</span>
        </div>
        <div class="disk-bar"><div class="disk-bar-fill" style="width:${pct}%"></div></div>
        <div class="disk-widget-sub mono">${escapeHtml(
          t('settings.volumeFree', {
            avail: formatBytes(vol.availableBytes),
            total: formatBytes(vol.totalBytes)
          })
        )}</div>
      `;
    } else {
      diskCard.classList.add('hidden');
    }
  }

  // Topbar scan button
  const scanBtn = document.getElementById('btn-scan-action');
  const scanLabel = document.getElementById('btn-scan-label');
  if (scanBtn && scanLabel) {
    if (scanStatus === 'scanning') {
      scanBtn.className = 'btn btn-danger-outline btn-scan';
      scanLabel.textContent = t('toolbar.cancel');
    } else {
      scanBtn.className = 'btn btn-primary btn-scan';
      scanLabel.textContent = scanReport ? t('toolbar.rescan') : t('toolbar.scan');
    }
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

  // Doctor status pill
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
        warnCount > 0 ? t('toolbar.doctorWarn', { count: warnCount }) : t('toolbar.doctorOk');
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

  // Bottom Selection Action Bar
  const selBar = document.getElementById('selection-bar');
  if (selBar) {
    const showBar =
      scanReport &&
      (activeView === 'overview' || activeView === 'treemap' || activeView === 'list') &&
      selectedIds.size > 0;
    selBar.classList.toggle('hidden', !showBar);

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
        skippedPermissions: 0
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
        if (evt.event === 'progress') {
          const cur = getState().scanProgress;
          const next = {
            ...cur,
            scannedEntries: evt.scannedEntries,
            foundItems: evt.foundItems,
            currentPath: evt.currentPath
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
        selectedIds: defaultSelected
      },
      'scan-complete'
    );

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
        drawer: {
          ...getState().drawer,
          executing: false,
          executionReport: report
        }
      },
      'execution-complete'
    );

    await refreshHistory();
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

      setState({ config: saved, scanReport: nextReport, selectedIds: nextSel }, 'whitelist');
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
      await refreshHistory();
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
    if (!getState().drawer.executing) closePreview();
  });

  document.addEventListener('click', (e) => {
    const pop = document.getElementById('popover-layer');
    if (!pop || pop.classList.contains('hidden')) return;
    if (!pop.contains(e.target) && !e.target.closest('[data-safety-popover]')) {
      hideSafetyPopover();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      hideSafetyPopover();
      if (getState().drawer.open && !getState().drawer.executing) {
        closePreview();
      }
    }
  });

  mediaDark?.addEventListener('change', () => {
    if (getState().config.theme === 'system') {
      applyTheme('system');
    }
  });
}

async function bootstrap() {
  const mockMode = !ipc.isTauriRuntime();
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
  bindGlobalChrome();

  subscribe((_, reason) => {
    renderShellChrome();
    if (reason === 'drawer') {
      renderPreviewDrawer(appCallbacks);
      return;
    }
    if (reason === 'language') {
      applyStaticTranslations();
    }
    renderActiveView();
    if (getState().drawer.open) {
      renderPreviewDrawer(appCallbacks);
    }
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

  await Promise.all([refreshDoctor(), refreshHistory()]);

  // Auto-populate browser Mock Mode preview so all views are immediately interactive.
  if (mockMode) {
    await runScan();
  }
}

bootstrap();
