// Raycast / Linear-caliber ⌘K / Ctrl+K Command Palette & Global Shortcut Resolver.
// Zero external dependencies, strict CSP compliant, bilingual (ZH/EN) fuzzy search.
import { t } from '../i18n.js';
import { escapeHtml, formatBytes, middleEllipsis } from '../format.js';
import { renderIcon, getItemToolIcon } from '../icons.js';
import { getState, setState } from '../state.js';
import { computePresetsFromItems } from '../ipc.js';

const isMacPlatform =
  typeof navigator !== 'undefined' && /mac|darwin/i.test(navigator.platform || navigator.userAgent || '');

let paletteOpen = false;
let paletteQuery = '';
let activeIdx = 0;
let previousFocusEl = null;
let boundCallbacks = null;
let currentVisibleEntries = [];

// ============================================================================
// PURE FUZZY SCORING & SHORTCUT RESOLUTION (Exported for jsc -m unit tests)
// ============================================================================

function scoreSingleToken(token, haystack, titleLower) {
  if (!token) return 1;
  // 1. Direct exact / prefix / substring in title (highest priority)
  const titleIdx = titleLower.indexOf(token);
  if (titleIdx === 0) return 140 - Math.min(30, titleLower.length * 0.25);
  if (titleIdx > 0) {
    const boundary = /[\s\-_/.:：（）()·]/.test(titleLower[titleIdx - 1]);
    return (boundary ? 115 : 95) - Math.min(25, titleIdx * 0.4);
  }

  // 2. Substring anywhere in haystack (keywords / path / ruleId / tags)
  const hayIdx = haystack.indexOf(token);
  if (hayIdx >= 0) {
    return 72 - Math.min(20, hayIdx * 0.15);
  }

  // 3. Word-initial acronym match on title (e.g. "st1" -> "Select Safe T1", "cl" -> "Cleanup List")
  const words = titleLower.split(/[\s\-_/.:：（）()·]+/).filter(Boolean);
  if (words.length >= 2 && token.length <= words.length + 2) {
    let wi = 0;
    let ti = 0;
    while (wi < words.length && ti < token.length) {
      if (words[wi].startsWith(token[ti])) {
        ti += 1;
      }
      wi += 1;
    }
    if (ti === token.length) {
      return 84;
    }
  }

  // 4. Ordered fuzzy subsequence on haystack with consecutive-character bonus
  let qi = 0;
  let score = 0;
  let consecutive = 0;
  for (let i = 0; i < haystack.length && qi < token.length; i += 1) {
    if (haystack[i] === token[qi]) {
      consecutive += 1;
      score += 4 + Math.min(10, consecutive * 2);
      if (i === 0 || /[\s\-_/.]/.test(haystack[i - 1])) score += 5;
      qi += 1;
    } else {
      consecutive = 0;
    }
  }
  if (qi === token.length) {
    return Math.min(68, 22 + score);
  }
  return 0;
}

/**
 * Computes a positive relevance score if every space-separated query token matches
 * `title` or `keywords` (supports English, Chinese CJK, acronyms, and subsequences).
 */
export function fuzzyScore(query, title, keywords = '') {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return 1;
  const titleLower = String(title || '').toLowerCase();
  const haystack = `${titleLower} ${String(keywords || '').toLowerCase()}`;

  const tokens = q.split(/\s+/).filter(Boolean);
  let total = 0;
  for (const tok of tokens) {
    const s = scoreSingleToken(tok, haystack, titleLower);
    if (s <= 0) return 0;
    total += s;
  }
  return total / tokens.length;
}

/**
 * Filters and ranks command entries by fuzzy query, preserving canonical section ordering
 * when query is empty and capping target results cleanly.
 */
export function filterPaletteEntries(entries, query) {
  const q = String(query || '').trim();
  if (!q) {
    const out = [];
    let targetShown = 0;
    for (const entry of entries) {
      if (entry.section === 'targets') {
        if (targetShown >= 6) continue;
        targetShown += 1;
      }
      out.push(entry);
    }
    return out;
  }

  const scored = [];
  for (const entry of entries) {
    const s = fuzzyScore(q, entry.title, entry.keywords);
    if (s > 0) {
      scored.push({ entry, score: s + (entry.boost || 0) });
    }
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return (a.entry.order || 0) - (b.entry.order || 0);
  });

  const navAndActions = scored.filter((x) => x.entry.section !== 'targets').map((x) => x.entry);
  const targets = scored
    .filter((x) => x.entry.section === 'targets')
    .slice(0, 10)
    .map((x) => x.entry);

  return [...navAndActions, ...targets];
}

/**
 * Pure global keyboard shortcut classifier (used by app.js & unit-tested in jsc).
 */
export function resolveGlobalShortcut(evt, ctx) {
  const key = String(evt.key || '');
  const lower = key.toLowerCase();
  const meta = Boolean(evt.metaKey);
  const ctrl = Boolean(evt.ctrlKey);
  const alt = Boolean(evt.altKey);
  const shift = Boolean(evt.shiftKey);

  // ⌘K / Ctrl+K toggles Command Palette everywhere (even from inputs)
  if ((meta || ctrl) && !alt && lower === 'k') {
    return { action: 'toggle-palette' };
  }

  // Escape priority: palette -> popover -> inspector -> preview drawer
  if (key === 'Escape') {
    if (ctx.paletteOpen) return { action: 'close-palette' };
    if (ctx.popoverOpen) return { action: 'close-popover' };
    if (ctx.inspectorOpen) return { action: 'close-inspector' };
    if (ctx.drawerOpen && !ctx.drawerExecuting) return { action: 'close-drawer' };
    return null;
  }

  // Scan trigger: ⌘R / Ctrl+R inside Tauri, or Alt+R / ⌘+Shift+S / Ctrl+Shift+R everywhere
  if (!ctx.isMockMode && (meta || ctrl) && !alt && lower === 'r') {
    return { action: 'run-scan' };
  }
  if ((alt && !meta && !ctrl && lower === 'r') || ((meta || ctrl) && shift && (lower === 's' || lower === 'r'))) {
    return { action: 'run-scan' };
  }

  // Single-key shortcuts are strictly suppressed inside inputs or open modals/drawers
  if (ctx.inEditable || ctx.paletteOpen || ctx.inspectorOpen || ctx.drawerOpen || meta || ctrl || alt) {
    return null;
  }

  const viewByDigit = {
    '1': 'overview',
    '2': 'treemap',
    '3': 'list',
    '4': 'history',
    '5': 'settings'
  };
  if (viewByDigit[key]) {
    return { action: 'navigate', view: viewByDigit[key] };
  }

  if (key === '/') {
    return ctx.activeView === 'list' ? { action: 'focus-list-search' } : { action: 'open-palette' };
  }

  return null;
}

// ============================================================================
// DYNAMIC COMMAND CATALOG BUILDER
// ============================================================================
function buildPaletteCatalog(state, callbacks) {
  const entries = [];
  let order = 0;

  const push = (entry) => {
    entries.push({ ...entry, order: order++ });
  };

  // Section 1: Navigation
  push({
    id: 'nav-overview',
    section: 'nav',
    iconHtml: renderIcon('overview', '', 15),
    title: t('nav.overview'),
    subtitle: 'Overview · Bento Dashboard',
    keywords: 'overview dashboard home bento 总览 仪表盘 首页 1',
    shortcut: '1',
    boost: 8,
    run: () => callbacks.navigate('overview')
  });

  push({
    id: 'nav-treemap',
    section: 'nav',
    iconHtml: renderIcon('treemap', '', 15),
    title: t('nav.treemap'),
    subtitle: `${t('treemap.modeTreemap')} / ${t('treemap.modeSunburst')}`,
    keywords: 'treemap sunburst space map chart 空间分布 矩形树图 旭日图 2',
    shortcut: '2',
    boost: 8,
    run: () => callbacks.navigate('treemap')
  });

  push({
    id: 'nav-list',
    section: 'nav',
    iconHtml: renderIcon('list', '', 15),
    title: t('nav.list'),
    subtitle: state.scanReport ? t('dashboard.itemsCount', { count: state.scanReport.items?.length || 0 }) : '',
    keywords: 'cleanup list table items filter search 清理清单 列表 明细 3',
    shortcut: '3',
    boost: 8,
    run: () => callbacks.navigate('list')
  });

  push({
    id: 'nav-history',
    section: 'nav',
    iconHtml: renderIcon('history', '', 15),
    title: t('nav.history'),
    subtitle: 'Audit JSONL · Undo Trash',
    keywords: 'history undo restore audit journal 历史 撤销 恢复 审计 4',
    shortcut: '4',
    boost: 7,
    run: () => callbacks.navigate('history')
  });

  push({
    id: 'nav-settings',
    section: 'nav',
    iconHtml: renderIcon('settings', '', 15),
    title: t('nav.settings'),
    subtitle: 'Scan Roots · Whitelist · System Doctor',
    keywords: 'settings config whitelist roots doctor fda 设置 诊断 白名单 5',
    shortcut: '5',
    boost: 7,
    run: () => callbacks.navigate('settings')
  });

  push({
    id: 'nav-mode-treemap',
    section: 'nav',
    iconHtml: renderIcon('treemap', '', 15),
    title: t('palette.actModeTreemap'),
    subtitle: t('nav.treemap'),
    keywords: 'treemap mode squarified space 矩形树图 空间分布',
    boost: 4,
    run: () => {
      setState({ treemap: { ...getState().treemap, vizMode: 'treemap' }, activeView: 'treemap' }, 'nav');
    }
  });

  push({
    id: 'nav-mode-sunburst',
    section: 'nav',
    iconHtml: renderIcon('sunburst', '', 15),
    title: t('palette.actModeSunburst'),
    subtitle: t('nav.treemap'),
    keywords: 'sunburst radial ring chart 旭日图 环形图 空间分布',
    boost: 5,
    run: () => {
      setState({ treemap: { ...getState().treemap, vizMode: 'sunburst' }, activeView: 'treemap' }, 'nav');
    }
  });

  // Section 2: Quick Presets & Actions
  push({
    id: 'act-rescan',
    section: 'actions',
    iconHtml: renderIcon(state.scanStatus === 'scanning' ? 'stop' : 'rescan', '', 15),
    title: state.scanStatus === 'scanning' ? t('toolbar.cancel') : t('palette.actRescan'),
    subtitle: state.scanStatus === 'scanning' ? t('toolbar.scanning') : t('toolbar.scan'),
    keywords: 'scan rescan refresh disk 扫描 重新扫描 刷新',
    shortcut: isMacPlatform ? (state.isMockMode ? '⌥R' : '⌘R') : 'Alt+R',
    boost: 10,
    run: () => callbacks.runScan()
  });

  if (state.scanReport) {
    push({
      id: 'act-select-safe',
      section: 'actions',
      iconHtml: renderIcon('shieldCheck', '', 15),
      title: t('palette.actSelectSafe'),
      subtitle: t('selection.selectSafeT1'),
      keywords: 'select safe t1 quick clean 勾选 安全 一键',
      boost: 6,
      run: () => callbacks.selectSafeT1()
    });

    if (state.selectedIds.size > 0) {
      push({
        id: 'act-preview',
        section: 'actions',
        iconHtml: renderIcon('trash', '', 15),
        title: t('palette.actPreviewCleanup'),
        subtitle: t('selection.selectedCount', { count: state.selectedIds.size }),
        keywords: 'preview cleanup dry run trash delete 预览 清理 废纸篓',
        boost: 8,
        run: () => callbacks.openPreview()
      });
    }

    // 4 Quick Cleanup Presets
    const presets =
      Array.isArray(state.presets) && state.presets.length > 0
        ? state.presets
        : computePresetsFromItems(state.scanReport.items || []);
    const presetDefs = [
      { id: 'safeQuick', icon: 'shieldCheck', titleKey: 'dashboard.presetSafeQuickTitle', kw: 'preset safe t1 quick clean 安全 快清 预设' },
      { id: 'aiMediaLogs', icon: 'catAgentData', titleKey: 'dashboard.presetAiMediaLogsTitle', kw: 'preset ai media recordings logs antigravity claude cursor 录屏 日志 预设' },
      { id: 'staleBuilds', icon: 'catProjectBuilds', titleKey: 'dashboard.presetStaleBuildsTitle', kw: 'preset stale builds rust target node_modules venv worktree 构建 产物 预设' },
      { id: 'deepCaches', icon: 'catModelsDocker', titleKey: 'dashboard.presetDeepCachesTitle', kw: 'preset models docker ollama huggingface vm audit 模型 容器 预设' }
    ];
    const presetMap = new Map(presets.map((p) => [p.id, p]));
    for (const def of presetDefs) {
      const p = presetMap.get(def.id);
      if (!p) continue;
      push({
        id: `preset-${def.id}`,
        section: 'actions',
        iconHtml: renderIcon(def.icon, '', 15),
        title: t(def.titleKey),
        subtitle: `${t('dashboard.itemsCount', { count: p.itemCount })} · ${formatBytes(p.reclaimableBytes, 1)}`,
        keywords: def.kw,
        badge: formatBytes(p.reclaimableBytes, 1),
        boost: 6,
        run: () => callbacks.applyPreset(p)
      });
    }
  }

  push({
    id: 'act-theme',
    section: 'actions',
    iconHtml: renderIcon(state.resolvedTheme === 'dark' ? 'sun' : 'moon', '', 15),
    title: t('palette.actToggleTheme'),
    subtitle: state.resolvedTheme === 'dark' ? t('settings.themeLight') : t('settings.themeDark'),
    keywords: 'theme dark light obsidian porcelain appearance 主题 深色 浅色 夜间 白天',
    boost: 5,
    run: () => callbacks.changeTheme(getState().resolvedTheme === 'dark' ? 'light' : 'dark')
  });

  push({
    id: 'act-lang',
    section: 'actions',
    iconHtml: renderIcon('globe', '', 15),
    title: t('palette.actSwitchLang'),
    subtitle: state.resolvedLang === 'zh-CN' ? 'English' : '简体中文',
    keywords: 'language english chinese zh en i18n 语言 中文 英文 切换',
    boost: 5,
    run: () => callbacks.changeLanguage(getState().resolvedLang === 'zh-CN' ? 'en' : 'zh-CN')
  });

  // Section 3: Scanned Targets (sorted by size descending -> Enter opens Item Detail Inspector)
  const items = [...(state.scanReport?.items || [])].sort(
    (a, b) =>
      Math.max(b.size?.reclaimableNowBytes || 0, b.size?.physicalBytes || 0) -
      Math.max(a.size?.reclaimableNowBytes || 0, a.size?.physicalBytes || 0)
  );

  for (const item of items) {
    const primaryBytes =
      (item.size?.reclaimableNowBytes || 0) > 0
        ? item.size.reclaimableNowBytes
        : item.size?.physicalBytes || 0;
    const riskShort =
      item.riskTier === 'safeRebuildable'
        ? t('risk.t1Short')
        : item.riskTier === 'cautionHistory'
        ? t('risk.t2Short')
        : t('risk.t3Short');

    push({
      id: `item-${item.id}`,
      section: 'targets',
      item,
      iconHtml: getItemToolIcon(item, 'tool-badge-sm'),
      title: item.name,
      subtitle: middleEllipsis(item.displayPath || item.path, 54),
      keywords: [item.ruleId, item.displayPath, item.path, ...(item.tags || []), item.category, riskShort].join(' '),
      riskTier: item.riskTier,
      riskShort,
      badge: formatBytes(primaryBytes, 1),
      boost: 2,
      run: () => callbacks.inspectItem(item)
    });
  }

  return entries;
}

// ============================================================================
// DOM RENDERING & LIFECYCLE
// ============================================================================
function renderResultsList(host) {
  const resultsEl = host.querySelector('#cmdk-results');
  if (!resultsEl || !boundCallbacks) return;

  const catalog = buildPaletteCatalog(getState(), boundCallbacks);
  const filtered = filterPaletteEntries(catalog, paletteQuery);
  currentVisibleEntries = filtered;

  if (activeIdx >= filtered.length) {
    activeIdx = Math.max(0, filtered.length - 1);
  }

  if (filtered.length === 0) {
    resultsEl.innerHTML = `
      <div class="cmdk-empty">
        <div class="cmdk-empty-icon" aria-hidden="true">${renderIcon('search', '', 20)}</div>
        <div class="cmdk-empty-title">${escapeHtml(t('palette.emptyTitle'))}</div>
        <div class="cmdk-empty-desc">${escapeHtml(t('palette.emptyDesc'))}</div>
      </div>
    `;
    return;
  }

  const sectionOrder = [
    { key: 'nav', label: t('palette.sectionNav') },
    { key: 'actions', label: t('palette.sectionActions') },
    { key: 'targets', label: t('palette.sectionTargets') }
  ];

  let flatIdx = 0;
  const htmlChunks = [];

  for (const sec of sectionOrder) {
    const group = filtered.filter((e) => e.section === sec.key);
    if (group.length === 0) continue;

    htmlChunks.push(`<div class="cmdk-section-label">${escapeHtml(sec.label)}</div>`);
    for (const entry of group) {
      const idx = flatIdx++;
      const isSelected = idx === activeIdx;
      htmlChunks.push(`
        <button
          type="button"
          class="cmdk-item ${isSelected ? 'is-active' : ''}"
          role="option"
          aria-selected="${isSelected ? 'true' : 'false'}"
          data-cmdk-idx="${idx}"
        >
          <span class="cmdk-item-icon" aria-hidden="true">${entry.iconHtml}</span>
          <span class="cmdk-item-copy">
            <span class="cmdk-item-title">${escapeHtml(entry.title)}</span>
            ${entry.subtitle ? `<span class="cmdk-item-sub ${entry.section === 'targets' ? 'mono' : ''}">${escapeHtml(entry.subtitle)}</span>` : ''}
          </span>
          <span class="cmdk-item-right">
            ${entry.riskTier ? `<span class="chip risk-${escapeHtml(entry.riskTier)}">${escapeHtml(entry.riskShort)}</span>` : ''}
            ${entry.badge ? `<span class="cmdk-item-badge mono tabular">${escapeHtml(entry.badge)}</span>` : ''}
            ${entry.shortcut ? `<kbd class="cmdk-kbd">${escapeHtml(entry.shortcut)}</kbd>` : ''}
          </span>
        </button>
      `);
    }
  }

  resultsEl.innerHTML = htmlChunks.join('');

  // Keep active entry scrolled into view cleanly
  const activeEl = resultsEl.querySelector('.cmdk-item.is-active');
  activeEl?.scrollIntoView({ block: 'nearest' });
}

function executeEntryAt(idx) {
  const entry = currentVisibleEntries[idx];
  if (!entry) return;
  closeCommandPalette(false);
  entry.run();
}

function renderPaletteModal() {
  const host = document.getElementById('command-palette-host');
  if (!host) return;

  if (!paletteOpen) {
    host.classList.add('hidden');
    host.innerHTML = '';
    return;
  }

  host.classList.remove('hidden');
  host.innerHTML = `
    <div class="cmdk-modal anim-palette-in" role="combobox" aria-expanded="true" aria-haspopup="listbox">
      <div class="cmdk-input-row">
        <span class="cmdk-input-icon" aria-hidden="true">${renderIcon('search', '', 16)}</span>
        <input
          type="text"
          id="cmdk-input"
          class="cmdk-input"
          value="${escapeHtml(paletteQuery)}"
          placeholder="${escapeHtml(t('palette.placeholder'))}"
          autocomplete="off"
          spellcheck="false"
        />
        <kbd class="cmdk-kbd">Esc</kbd>
      </div>
      <div class="cmdk-results" id="cmdk-results" role="listbox"></div>
      <div class="cmdk-footer">
        <div class="cmdk-footer-hints">
          <span>${escapeHtml(t('palette.footerNavigate'))}</span>
          <span>${escapeHtml(t('palette.footerExecute'))}</span>
          <span>${escapeHtml(t('palette.footerClose'))}</span>
        </div>
        <span class="cmdk-footer-brand">AgentSweep</span>
      </div>
    </div>
  `;

  renderResultsList(host);

  const inputEl = host.querySelector('#cmdk-input');
  inputEl?.focus();

  inputEl?.addEventListener('input', (e) => {
    paletteQuery = e.target.value;
    activeIdx = 0;
    renderResultsList(host);
  });

  inputEl?.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || (e.ctrlKey && e.key.toLowerCase() === 'n')) {
      e.preventDefault();
      if (currentVisibleEntries.length > 0) {
        activeIdx = (activeIdx + 1) % currentVisibleEntries.length;
        renderResultsList(host);
      }
      return;
    }
    if (e.key === 'ArrowUp' || (e.ctrlKey && e.key.toLowerCase() === 'p')) {
      e.preventDefault();
      if (currentVisibleEntries.length > 0) {
        activeIdx = (activeIdx - 1 + currentVisibleEntries.length) % currentVisibleEntries.length;
        renderResultsList(host);
      }
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      executeEntryAt(activeIdx);
      return;
    }
    if (e.key === 'Tab') {
      // Keep focus trapped inside the Command Palette input
      e.preventDefault();
      inputEl.focus();
    }
  });

  host.onclick = (e) => {
    if (e.target === host) {
      closeCommandPalette(true);
      return;
    }
    const opt = e.target.closest('.cmdk-item[data-cmdk-idx]');
    if (opt) {
      executeEntryAt(Number(opt.getAttribute('data-cmdk-idx')));
    }
  };

  host.onmousemove = (e) => {
    const opt = e.target.closest('.cmdk-item[data-cmdk-idx]');
    if (!opt) return;
    const idx = Number(opt.getAttribute('data-cmdk-idx'));
    if (Number.isFinite(idx) && idx !== activeIdx) {
      activeIdx = idx;
      host.querySelectorAll('.cmdk-item').forEach((node) => {
        const isAct = Number(node.getAttribute('data-cmdk-idx')) === activeIdx;
        node.classList.toggle('is-active', isAct);
        node.setAttribute('aria-selected', isAct ? 'true' : 'false');
      });
    }
  };
}

export function isCommandPaletteOpen() {
  return paletteOpen;
}

export function openCommandPalette() {
  if (paletteOpen) return;
  previousFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  paletteOpen = true;
  paletteQuery = '';
  activeIdx = 0;
  renderPaletteModal();
}

export function closeCommandPalette(restoreFocus = true) {
  if (!paletteOpen) return;
  paletteOpen = false;
  paletteQuery = '';
  activeIdx = 0;
  currentVisibleEntries = [];
  renderPaletteModal();
  if (restoreFocus && previousFocusEl && document.body.contains(previousFocusEl)) {
    previousFocusEl.focus();
  }
  previousFocusEl = null;
}

export function toggleCommandPalette() {
  if (paletteOpen) closeCommandPalette(true);
  else openCommandPalette();
}

export function initCommandPalette(callbacks) {
  boundCallbacks = callbacks;
  window.addEventListener('agentsweep:open-cmdk', (e) => {
    e.preventDefault();
    toggleCommandPalette();
  });
}
