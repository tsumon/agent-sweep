// Settings Bento (Scan Roots, Custom Gradient Active-Days Slider, Visual Theme & Language Cards,
// Category Toggles, 2-Col Whitelist, System Doctor) AND History Vertical Timeline + Lifetime Savings Hero.
import { t, formatDoctorNotice } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  splitFormattedBytes,
  formatCount,
  formatRelativeTime,
  formatDateTime,
  middleEllipsis
} from '../format.js';
import { renderIcon, getCategoryIcon, getItemToolIcon } from '../icons.js';
import { CATEGORY_ORDER, getState } from '../state.js';

const ACTIVE_DAYS_TICKS = [3, 7, 14, 30, 60];
const collapsedHistoryRuns = new Set();

// ============================================================================
// 1. SETTINGS & SYSTEM DOCTOR BENTO VIEW
// ============================================================================
function renderThemePreviewCard(mode, activeTheme, title, desc) {
  const isActive = activeTheme === mode;
  return `
    <button
      type="button"
      class="theme-preview-card theme-swatch-${escapeHtml(mode)} ${isActive ? 'is-active' : ''}"
      data-select-theme="${escapeHtml(mode)}"
      aria-pressed="${isActive ? 'true' : 'false'}"
    >
      <div class="theme-mini-window" aria-hidden="true">
        <div class="theme-mini-sidebar">
          <span class="mini-dots"><i></i><i></i><i></i></span>
          <span class="mini-nav-bar is-accent"></span>
          <span class="mini-nav-bar"></span>
          <span class="mini-nav-bar"></span>
        </div>
        <div class="theme-mini-main">
          <span class="mini-topbar"></span>
          <div class="mini-bento">
            <span class="mini-card mini-card-hero"></span>
            <span class="mini-card mini-card-side"></span>
          </div>
          <div class="mini-cards-row">
            <span class="mini-chip"></span>
            <span class="mini-chip"></span>
            <span class="mini-chip"></span>
          </div>
        </div>
        ${isActive ? `<span class="theme-check-ring">${renderIcon('check', '', 11)}</span>` : ''}
      </div>
      <div class="theme-preview-meta">
        <span class="theme-preview-title">${escapeHtml(title)}</span>
        <span class="theme-preview-desc">${escapeHtml(desc)}</span>
      </div>
    </button>
  `;
}

function renderLangCard(code, activeLang, title, desc) {
  const isActive = activeLang === code;
  return `
    <button
      type="button"
      class="lang-choice-card ${isActive ? 'is-active' : ''}"
      data-select-lang="${escapeHtml(code)}"
      aria-pressed="${isActive ? 'true' : 'false'}"
    >
      <div class="lang-choice-head">
        <span class="lang-choice-title">${escapeHtml(title)}</span>
        ${isActive ? `<span class="lang-check-dot">${renderIcon('check', '', 11)}</span>` : ''}
      </div>
      <span class="lang-choice-desc">${escapeHtml(desc)}</span>
    </button>
  `;
}

export function renderSettings(container, callbacks) {
  const { config, doctor } = getState();
  const scanRoots = config.scanRoots || [];
  const whitelistPaths = config.whitelistPaths || [];
  const whitelistGlobs = config.whitelistGlobs || [];
  const enabledSet = new Set(config.enabledCategories || CATEGORY_ORDER);
  const activeDays = Math.min(90, Math.max(1, Number(config.activeDaysThreshold) || 7));
  const sliderPct = (((activeDays - 1) / 89) * 100).toFixed(1);

  const rootsHtml =
    scanRoots.length > 0
      ? scanRoots
          .map(
            (root, idx) => `
          <div class="path-item">
            <span class="path-item-left">
              <span class="path-item-icon" aria-hidden="true">${renderIcon('folder', '', 13)}</span>
              <span class="path-item-text mono" title="${escapeHtml(root)}">${escapeHtml(root)}</span>
            </span>
            <button type="button" class="btn btn-ghost btn-xs" data-remove-root="${idx}">${escapeHtml(t('settings.removeBtn'))}</button>
          </div>
        `
          )
          .join('')
      : `<div class="settings-empty-note">${escapeHtml(t('settings.emptyList'))}</div>`;

  const wlPathsHtml =
    whitelistPaths.length > 0
      ? whitelistPaths
          .map(
            (p, idx) => `
          <div class="path-item">
            <span class="path-item-left">
              <span class="path-item-icon" aria-hidden="true">${renderIcon('shieldCheck', '', 13)}</span>
              <span class="path-item-text mono" title="${escapeHtml(p)}">${escapeHtml(p)}</span>
            </span>
            <button type="button" class="btn btn-ghost btn-xs" data-remove-wl-path="${idx}">${escapeHtml(t('settings.removeBtn'))}</button>
          </div>
        `
          )
          .join('')
      : `<div class="settings-empty-note">${escapeHtml(t('settings.emptyList'))}</div>`;

  const wlGlobsHtml =
    whitelistGlobs.length > 0
      ? whitelistGlobs
          .map(
            (g, idx) => `
          <div class="path-item">
            <span class="path-item-left">
              <span class="path-item-icon" aria-hidden="true">${renderIcon('filter', '', 13)}</span>
              <span class="path-item-text mono">${escapeHtml(g)}</span>
            </span>
            <button type="button" class="btn btn-ghost btn-xs" data-remove-wl-glob="${idx}">${escapeHtml(t('settings.removeBtn'))}</button>
          </div>
        `
          )
          .join('')
      : `<div class="settings-empty-note">${escapeHtml(t('settings.emptyList'))}</div>`;

  const catTogglesHtml = CATEGORY_ORDER.map(
    (cat) => `
    <div class="toggle-row cat-${cat}">
      <div class="toggle-row-left">
        <span class="settings-cat-icon" aria-hidden="true">${getCategoryIcon(cat, '', 15)}</span>
        <div class="toggle-row-copy">
          <div class="toggle-row-title">${escapeHtml(t('categories.' + cat))}</div>
          <div class="toggle-row-desc">${escapeHtml(t('categories.' + cat + 'Desc'))}</div>
        </div>
      </div>
      <label class="switch">
        <input type="checkbox" data-toggle-cat="${cat}" ${enabledSet.has(cat) ? 'checked' : ''} />
        <span class="switch-track"></span>
      </label>
    </div>
  `
  ).join('');

  const fdaBadge =
    doctor?.os !== 'macos'
      ? `<span class="chip chip-neutral">${escapeHtml(t('settings.fdaNotApplicable'))}</span>`
      : doctor.hasFullDiskAccess
      ? `<span class="chip risk-safeRebuildable">${escapeHtml(t('settings.fdaGranted'))}</span>`
      : `<span class="chip risk-cautionHistory">${escapeHtml(t('settings.fdaMissing'))}</span>
         <button type="button" class="btn btn-secondary btn-xs" data-settings-action="open-fda">${escapeHtml(t('dashboard.fdaButton'))}</button>`;

  const toolsHtml = (doctor?.availableTools || [])
    .map(
      (tool) => `
      <span class="tool-pill ${tool.available ? 'is-ok' : 'is-miss'}">
        <span class="tool-dot"></span>
        ${getItemToolIcon({ ruleId: tool.name, name: tool.name, tags: [tool.name] }, 'tool-badge-xs')}
        <strong class="mono">${escapeHtml(tool.name)}</strong>
        ${tool.version ? `<span class="tool-pill-ver mono">${escapeHtml(tool.version)}</span>` : ''}
      </span>
    `
    )
    .join('');

  const volumesHtml = (doctor?.diskVolumes || [])
    .map((vol) => {
      const used = Math.max(0, (vol.totalBytes || 0) - (vol.availableBytes || 0));
      const pct = vol.totalBytes > 0 ? Math.min(100, Math.round((used / vol.totalBytes) * 100)) : 0;
      return `
        <div class="disk-widget">
          <div class="disk-widget-row">
            <span class="disk-widget-name">
              ${renderIcon('hardDrive', '', 13)}
              <span>${escapeHtml(vol.name || vol.mountPoint)}</span>
              <span class="disk-mount-sub mono">(${escapeHtml(vol.mountPoint)})</span>
            </span>
            <span class="disk-widget-free mono tabular">${pct}%</span>
          </div>
          <div class="disk-bar"><div class="disk-bar-fill" style="width:${pct}%"></div></div>
          <div class="disk-widget-sub mono tabular">${escapeHtml(t('settings.volumeFree', { avail: formatBytes(vol.availableBytes), total: formatBytes(vol.totalBytes) }))}</div>
        </div>
      `;
    })
    .join('');

  const noticesHtml = (doctor?.notices || [])
    .map((n) => {
      const localized = formatDoctorNotice(n);
      const isWarn = n.severity === 'warn';
      return `
      <div class="banner ${isWarn ? 'banner-warn' : 'banner-info'} banner-compact">
        <div class="banner-body">
          <span class="banner-icon" aria-hidden="true">${renderIcon(isWarn ? 'alertTriangle' : 'info', '', 15)}</span>
          <div>
            <p class="banner-title">${escapeHtml(localized.title)}</p>
            <p class="banner-text">${escapeHtml(localized.detail)}</p>
          </div>
        </div>
      </div>
    `;
    })
    .join('');

  const activeThemePref = config.theme || 'system';
  const activeLangPref = config.language || 'auto';

  container.innerHTML = `
    <div class="view-container">
      <div class="settings-grid">
        <!-- Row 1 Left: Scan Roots -->
        <section class="card settings-bento-card anim-enter">
          <div class="card-header">
            <div class="settings-head-left">
              <span class="settings-section-icon" aria-hidden="true">${renderIcon('folderOpen', '', 16)}</span>
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.scanRootsTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.scanRootsDesc'))}</p>
              </div>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="pick-root">
              ${renderIcon('folder', '', 13)}
              <span>${escapeHtml(t('settings.addFolder'))}</span>
            </button>
          </div>
          <div class="path-list settings-grow-list">${rootsHtml}</div>
          <div class="inline-add-row">
            <input type="text" id="input-add-root" class="input mono" placeholder="${escapeHtml(t('settings.addPathPlaceholder'))}" />
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="add-root-text">${escapeHtml(t('settings.addBtn'))}</button>
          </div>
        </section>

        <!-- Row 1 Right: Custom Gradient Active-Days Range Slider -->
        <section class="card settings-bento-card anim-enter stagger-1">
          <div class="card-header">
            <div class="settings-head-left">
              <span class="settings-section-icon" aria-hidden="true">${renderIcon('clock', '', 16)}</span>
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.activeDaysTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.activeDaysDesc'))}</p>
              </div>
            </div>
          </div>
          <div class="slider-wrap settings-slider-body">
            <div class="slider-header">
              <span class="slider-range-label tabular">1d — 90d</span>
              <span id="active-days-readout" class="slider-value tabular">${escapeHtml(t('settings.activeDaysUnit', { days: activeDays }))}</span>
            </div>
            <div class="gradient-slider-box">
              <input
                type="range"
                id="slider-active-days"
                class="range-slider range-slider-gradient"
                min="1"
                max="90"
                step="1"
                value="${activeDays}"
                style="--slider-pct:${sliderPct}%"
              />
            </div>
            <div class="slider-ticks-row" role="group" aria-label="Active days presets">
              ${ACTIVE_DAYS_TICKS.map(
                (d) => `
                <button type="button" class="slider-tick-btn tabular ${activeDays === d ? 'is-active' : ''}" data-preset-days="${d}">
                  ${escapeHtml(t('settings.daysTickLabel', { days: d }))}
                </button>
              `
              ).join('')}
            </div>
            <div class="slider-protection-note">
              <span class="slider-protection-icon" aria-hidden="true">${renderIcon('shieldCheck', '', 14)}</span>
              <span>${escapeHtml(t('settings.activeDaysFootnote'))}</span>
            </div>
          </div>
        </section>

        <!-- Row 2 Left: Visual Theme Preview Cards & Tactile Language Cards -->
        <section class="card settings-bento-card anim-enter stagger-2">
          <div class="card-header">
            <div class="settings-head-left">
              <span class="settings-section-icon" aria-hidden="true">${renderIcon('sparkles', '', 16)}</span>
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.appearanceTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.appearanceDesc'))}</p>
              </div>
            </div>
          </div>

          <div class="appearance-stack">
            <div>
              <h3 class="plan-section-title">${escapeHtml(t('settings.themeLabel'))}</h3>
              <div class="theme-cards-grid" role="radiogroup" aria-label="${escapeHtml(t('settings.themeLabel'))}">
                ${renderThemePreviewCard('dark', activeThemePref, t('settings.themeObsidianTitle'), t('settings.themeObsidianDesc'))}
                ${renderThemePreviewCard('light', activeThemePref, t('settings.themePorcelainTitle'), t('settings.themePorcelainDesc'))}
                ${renderThemePreviewCard('system', activeThemePref, t('settings.themeSystemTitle'), t('settings.themeSystemDesc'))}
              </div>
            </div>

            <div>
              <h3 class="plan-section-title">${escapeHtml(t('settings.languageLabel'))}</h3>
              <div class="lang-cards-grid" role="radiogroup" aria-label="${escapeHtml(t('settings.languageLabel'))}">
                ${renderLangCard('auto', activeLangPref, t('settings.langAutoShort'), t('settings.langAutoDesc'))}
                ${renderLangCard('zh-CN', activeLangPref, '简体中文', t('settings.langZhDesc'))}
                ${renderLangCard('en', activeLangPref, 'English', t('settings.langEnDesc'))}
              </div>
            </div>
          </div>
        </section>

        <!-- Row 2 Right: Enabled Scan Categories -->
        <section class="card settings-bento-card anim-enter stagger-3">
          <div class="card-header">
            <div class="settings-head-left">
              <span class="settings-section-icon" aria-hidden="true">${renderIcon('layers', '', 16)}</span>
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.categoriesTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.categoriesDesc'))}</p>
              </div>
            </div>
          </div>
          <div class="toggle-list">${catTogglesHtml}</div>
        </section>

        <!-- Row 3 Full: Protected Whitelist Paths & Globs (Balanced 2-Col Inner Split) -->
        <section class="card settings-card-full anim-enter stagger-4">
          <div class="card-header">
            <div class="settings-head-left">
              <span class="settings-section-icon" aria-hidden="true">${renderIcon('shieldCheck', '', 16)}</span>
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.whitelistTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.whitelistDesc'))}</p>
              </div>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="pick-wl-path">
              ${renderIcon('folder', '', 13)}
              <span>${escapeHtml(t('settings.addFolder'))}</span>
            </button>
          </div>
          <div class="whitelist-split-grid">
            <div class="whitelist-col">
              <h3 class="plan-section-title">${escapeHtml(t('settings.whitelistPaths'))}</h3>
              <div class="path-list">${wlPathsHtml}</div>
              <div class="inline-add-row">
                <input type="text" id="input-add-wl-path" class="input mono" placeholder="${escapeHtml(t('settings.addPathPlaceholder'))}" />
                <button type="button" class="btn btn-secondary btn-sm" data-settings-action="add-wl-path-text">${escapeHtml(t('settings.addBtn'))}</button>
              </div>
            </div>
            <div class="whitelist-col">
              <h3 class="plan-section-title">${escapeHtml(t('settings.whitelistGlobs'))}</h3>
              <div class="path-list">${wlGlobsHtml}</div>
              <div class="inline-add-row">
                <input type="text" id="input-add-wl-glob" class="input mono" placeholder="${escapeHtml(t('settings.globPlaceholder'))}" />
                <button type="button" class="btn btn-secondary btn-sm" data-settings-action="add-wl-glob-text">${escapeHtml(t('settings.addBtn'))}</button>
              </div>
            </div>
          </div>
        </section>

        <!-- Row 4 Full: System Doctor Diagnostics Card -->
        <section class="card settings-card-full anim-enter stagger-5">
          <div class="card-header">
            <div class="settings-head-left">
              <span class="settings-section-icon" aria-hidden="true">${renderIcon('activity', '', 16)}</span>
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.doctorTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.doctorDesc'))}</p>
              </div>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="refresh-doctor">
              ${renderIcon('refresh', '', 13)}
              <span>${escapeHtml(t('settings.refreshDoctor'))}</span>
            </button>
          </div>

          <div class="doctor-summary-grid">
            <div class="disk-widget">
              <div class="disk-widget-row">
                <span class="disk-widget-name">
                  ${renderIcon('cpu', '', 13)}
                  <span>${escapeHtml(t('settings.osPlatform'))}</span>
                </span>
                <span class="doctor-platform-val mono">${escapeHtml(doctor ? `${doctor.os} / ${doctor.arch}` : '—')}</span>
              </div>
              <div class="disk-widget-row doctor-fda-row">
                <span class="doctor-fda-label">${escapeHtml(t('settings.fdaStatus'))}</span>
                <div class="doctor-fda-actions">${fdaBadge}</div>
              </div>
            </div>
            ${volumesHtml}
          </div>

          <div class="doctor-tools-section">
            <h3 class="plan-section-title">${escapeHtml(t('settings.cliTools'))}</h3>
            <div class="tools-grid">${toolsHtml || '<span class="settings-empty-note">—</span>'}</div>
          </div>

          ${
            noticesHtml
              ? `<div class="doctor-notices-section">
                  <h3 class="plan-section-title">${escapeHtml(t('settings.noticesTitle'))}</h3>
                  <div class="advisory-stack">${noticesHtml}</div>
                </div>`
              : ''
          }
        </section>
      </div>
    </div>
  `;

  bindSettingsEvents(container, callbacks);
}

function bindSettingsEvents(container, callbacks) {
  const slider = container.querySelector('#slider-active-days');
  const readout = container.querySelector('#active-days-readout');
  slider?.addEventListener('input', (e) => {
    const val = Math.min(90, Math.max(1, Number(e.target.value) || 7));
    const pct = (((val - 1) / 89) * 100).toFixed(1);
    e.target.style.setProperty('--slider-pct', `${pct}%`);
    if (readout) readout.textContent = t('settings.activeDaysUnit', { days: val });
  });
  slider?.addEventListener('change', (e) => {
    const val = Math.min(90, Math.max(1, Number(e.target.value) || 7));
    callbacks.updateConfig({ activeDaysThreshold: val });
  });

  container.onchange = (e) => {
    const catCb = e.target.closest('input[data-toggle-cat]');
    if (catCb) {
      const cat = catCb.getAttribute('data-toggle-cat');
      const cur = new Set(getState().config.enabledCategories || CATEGORY_ORDER);
      if (catCb.checked) cur.add(cat);
      else cur.delete(cat);
      const next = CATEGORY_ORDER.filter((c) => cur.has(c));
      callbacks.updateConfig({ enabledCategories: next });
    }
  };

  container.onclick = async (e) => {
    const themeCard = e.target.closest('[data-select-theme]');
    if (themeCard) {
      callbacks.changeTheme(themeCard.getAttribute('data-select-theme'));
      return;
    }

    const langCard = e.target.closest('[data-select-lang]');
    if (langCard) {
      callbacks.changeLanguage(langCard.getAttribute('data-select-lang'));
      return;
    }

    const presetBtn = e.target.closest('[data-preset-days]');
    if (presetBtn) {
      const days = Number(presetBtn.getAttribute('data-preset-days'));
      callbacks.updateConfig({ activeDaysThreshold: days });
      return;
    }

    const rmRoot = e.target.closest('[data-remove-root]');
    if (rmRoot) {
      const idx = Number(rmRoot.getAttribute('data-remove-root'));
      const next = [...(getState().config.scanRoots || [])];
      next.splice(idx, 1);
      callbacks.updateConfig({ scanRoots: next });
      return;
    }

    const rmWlPath = e.target.closest('[data-remove-wl-path]');
    if (rmWlPath) {
      const idx = Number(rmWlPath.getAttribute('data-remove-wl-path'));
      const next = [...(getState().config.whitelistPaths || [])];
      next.splice(idx, 1);
      callbacks.updateConfig({ whitelistPaths: next });
      return;
    }

    const rmWlGlob = e.target.closest('[data-remove-wl-glob]');
    if (rmWlGlob) {
      const idx = Number(rmWlGlob.getAttribute('data-remove-wl-glob'));
      const next = [...(getState().config.whitelistGlobs || [])];
      next.splice(idx, 1);
      callbacks.updateConfig({ whitelistGlobs: next });
      return;
    }

    const actBtn = e.target.closest('[data-settings-action]');
    if (!actBtn) return;
    const action = actBtn.getAttribute('data-settings-action');

    if (action === 'pick-root') {
      const dir = await callbacks.pickDir();
      if (dir) {
        const cur = getState().config.scanRoots || [];
        if (!cur.includes(dir)) callbacks.updateConfig({ scanRoots: [...cur, dir] });
      }
    } else if (action === 'add-root-text') {
      const inp = container.querySelector('#input-add-root');
      const val = (inp?.value || '').trim();
      if (val) {
        const cur = getState().config.scanRoots || [];
        if (!cur.includes(val)) callbacks.updateConfig({ scanRoots: [...cur, val] });
      }
    } else if (action === 'pick-wl-path') {
      const dir = await callbacks.pickDir();
      if (dir) {
        const cur = getState().config.whitelistPaths || [];
        if (!cur.includes(dir)) callbacks.updateConfig({ whitelistPaths: [...cur, dir] });
      }
    } else if (action === 'add-wl-path-text') {
      const inp = container.querySelector('#input-add-wl-path');
      const val = (inp?.value || '').trim();
      if (val) {
        const cur = getState().config.whitelistPaths || [];
        if (!cur.includes(val)) callbacks.updateConfig({ whitelistPaths: [...cur, val] });
      }
    } else if (action === 'add-wl-glob-text') {
      const inp = container.querySelector('#input-add-wl-glob');
      const val = (inp?.value || '').trim();
      if (val) {
        const cur = getState().config.whitelistGlobs || [];
        if (!cur.includes(val)) callbacks.updateConfig({ whitelistGlobs: [...cur, val] });
      }
    } else if (action === 'refresh-doctor') {
      callbacks.refreshDoctor();
    } else if (action === 'open-fda') {
      callbacks.openFdaSettings();
    }
  };
}

// ============================================================================
// 2. HISTORY VERTICAL TIMELINE & LIFETIME SAVINGS HERO VIEW
// ============================================================================
function historyStatusBadge(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'trashed') return { cls: 'risk-safeRebuildable', label: t('history.statusTrashed') };
  if (s === 'deleted') return { cls: 'risk-highRiskExternal', label: t('history.statusDeleted') };
  if (s === 'delegated') return { cls: 'chip-info', label: t('history.statusDelegated') };
  if (s === 'restored') return { cls: 'chip-neutral', label: t('history.statusRestored') };
  if (s === 'skipped') return { cls: 'risk-cautionHistory', label: t('history.statusSkipped') };
  return { cls: 'risk-highRiskExternal', label: t('history.statusFailed') };
}

function resolveRunModeBadge(entries) {
  const kinds = new Set();
  for (const e of entries || []) {
    const act = String(e.action || e.status || '').toLowerCase();
    if (act.includes('permanent') || act === 'deleted') kinds.add('permanent');
    else if (act.includes('cli') || act === 'delegated') kinds.add('cli');
    else kinds.add('trash');
  }
  if (kinds.size > 1) return { cls: 'chip-neutral', icon: 'layers', label: t('history.modeMixedBadge') };
  if (kinds.has('permanent')) return { cls: 'risk-highRiskExternal', icon: 'alertTriangle', label: t('history.modePermanentBadge') };
  if (kinds.has('cli')) return { cls: 'chip-info', icon: 'terminal', label: t('history.modeCliBadge') };
  return { cls: 'risk-safeRebuildable', icon: 'trash', label: t('history.modeTrashBadge') };
}

function renderLifetimeSavingsHero(savingsStats, history) {
  const stats = savingsStats || {
    totalFreedBytes: (history || []).reduce((acc, e) => acc + (e.freedBytes || 0), 0),
    totalRuns: new Set((history || []).map((e) => e.runId)).size,
    totalItemsCleaned: (history || []).length,
    byCategory: { agentData: 0, projectBuilds: 0, toolCaches: 0, modelsDocker: 0 }
  };

  const split = splitFormattedBytes(stats.totalFreedBytes || 0, 2);
  const byCat = stats.byCategory || {};
  const catSum = Math.max(
    1,
    CATEGORY_ORDER.reduce((acc, cat) => acc + (byCat[cat] || 0), 0)
  );
  const hasCatBreakdown = CATEGORY_ORDER.some((cat) => (byCat[cat] || 0) > 0);

  const barSegs = CATEGORY_ORDER.map((cat) => {
    const val = byCat[cat] || 0;
    if (val <= 0) return '';
    const pct = (val / catSum) * 100;
    return `<div class="history-cat-seg cat-${cat}" style="width:${pct.toFixed(2)}%" title="${escapeHtml(`${t('categories.' + cat)}: ${formatBytes(val, 1)}`)}"></div>`;
  }).join('');

  const catLegend = CATEGORY_ORDER.map((cat) => {
    const val = byCat[cat] || 0;
    return `
      <span class="history-cat-legend-item cat-${cat}">
        <span class="cat-dot"></span>
        <span>${escapeHtml(t(`categories.${cat}`))}</span>
        <strong class="mono tabular">${escapeHtml(formatBytes(val, 1))}</strong>
      </span>
    `;
  }).join('');

  return `
    <section class="hero-card history-hero-card anim-enter">
      <div class="history-hero-top">
        <div class="history-hero-primary">
          <div class="hero-kicker">
            ${renderIcon('sparkles', '', 13)}
            <span>${escapeHtml(t('history.lifetimeHeroTitle'))}</span>
          </div>
          <div class="hero-value tabular">
            <span>${escapeHtml(split.value)}</span><span class="hero-value-unit">${escapeHtml(split.unit)}</span>
          </div>
        </div>

        <div class="history-hero-kpis">
          <div class="history-kpi-box">
            <span class="history-kpi-label">${escapeHtml(t('history.lifetimeTotalRuns'))}</span>
            <span class="history-kpi-val mono tabular">${escapeHtml(formatCount(stats.totalRuns || 0))}</span>
          </div>
          <div class="history-kpi-box">
            <span class="history-kpi-label">${escapeHtml(t('history.lifetimeItemsCleaned'))}</span>
            <span class="history-kpi-val mono tabular">${escapeHtml(formatCount(stats.totalItemsCleaned || 0))}</span>
          </div>
        </div>
      </div>

      ${
        hasCatBreakdown
          ? `<div class="history-cat-breakdown">
              <div class="history-cat-bar-label">${escapeHtml(t('history.lifetimeByCategory'))}</div>
              <div class="history-cat-bar">${barSegs}</div>
              <div class="history-cat-legend">${catLegend}</div>
            </div>`
          : ''
      }
    </section>
  `;
}

export function renderHistory(container, callbacks) {
  const { history, savingsStats } = getState();

  const headerHtml = `
    <div class="card-header history-page-header">
      <div class="settings-head-left">
        <span class="settings-section-icon" aria-hidden="true">${renderIcon('history', '', 16)}</span>
        <div>
          <h2 class="card-title">${escapeHtml(t('history.title'))}</h2>
          <p class="card-subtitle">${escapeHtml(t('history.subtitle'))}</p>
        </div>
      </div>
      <button type="button" class="btn btn-secondary btn-sm" data-history-action="refresh">
        ${renderIcon('refresh', '', 13)}
        <span>${escapeHtml(t('history.refresh'))}</span>
      </button>
    </div>
  `;

  if (!history || history.length === 0) {
    container.innerHTML = `
      <div class="view-container">
        ${headerHtml}
        ${renderLifetimeSavingsHero(savingsStats, [])}
        <div class="empty-state anim-enter">
          <div class="empty-icon" aria-hidden="true">${renderIcon('history', '', 24)}</div>
          <h3 class="empty-title">${escapeHtml(t('history.emptyTitle'))}</h3>
          <p class="empty-desc">${escapeHtml(t('history.emptyDesc'))}</p>
        </div>
      </div>
    `;
    container.onclick = (e) => {
      if (e.target.closest('[data-history-action="refresh"]')) callbacks.refreshHistory();
    };
    return;
  }

  // Group audit entries by runId preserving recency order
  const groups = new Map();
  for (const entry of history) {
    const key = entry.runId || 'unknown';
    if (!groups.has(key)) {
      groups.set(key, {
        runId: key,
        timestamp: entry.timestamp,
        totalFreed: 0,
        hasRestorable: false,
        entries: []
      });
    }
    const g = groups.get(key);
    g.entries.push(entry);
    g.totalFreed += entry.freedBytes || 0;
    if (String(entry.status || '').toLowerCase() === 'trashed') {
      g.hasRestorable = true;
    }
  }

  const timelineItemsHtml = Array.from(groups.values())
    .map((g, idx) => {
      const modeBadge = resolveRunModeBadge(g.entries);
      const isCollapsed = collapsedHistoryRuns.has(g.runId);
      const entryRows = g.entries
        .map((e) => {
          const badge = historyStatusBadge(e.status);
          return `
            <div class="run-entry-row">
              <div class="run-entry-left">
                ${getItemToolIcon({ ruleId: e.ruleId, path: e.path, name: e.path }, 'tool-badge-sm')}
                <div class="run-entry-copy">
                  <div class="run-entry-path mono" title="${escapeHtml(e.path)}">
                    ${escapeHtml(middleEllipsis(e.path, 66))}
                  </div>
                  <div class="run-entry-sub">
                    <span>${escapeHtml(e.ruleId || e.action || '')}</span>
                    ${e.trashedLocation ? ` · Trash: <span class="mono">${escapeHtml(middleEllipsis(e.trashedLocation, 40))}</span>` : ''}
                    ${e.error ? ` · <span class="run-entry-error">${escapeHtml(e.error)}</span>` : ''}
                  </div>
                </div>
              </div>
              <span class="chip ${badge.cls}">${escapeHtml(badge.label)}</span>
              <span class="run-entry-bytes mono tabular">${escapeHtml(formatBytes(e.freedBytes || 0))}</span>
              <span class="run-entry-time tabular">${escapeHtml(formatDateTime(e.timestamp))}</span>
            </div>
          `;
        })
        .join('');

      return `
        <div class="timeline-node anim-enter stagger-${Math.min(idx + 1, 6)}">
          <div class="timeline-rail" aria-hidden="true">
            <span class="timeline-dot ${g.hasRestorable ? 'is-restorable' : ''}"></span>
            <span class="timeline-line"></span>
          </div>
          <article class="run-card timeline-run-card">
            <div class="run-card-head">
              <div class="run-card-meta">
                <strong class="run-card-id mono">${escapeHtml(t('history.runId'))} ${escapeHtml(g.runId)}</strong>
                <span class="chip ${modeBadge.cls}">
                  ${renderIcon(modeBadge.icon, '', 11)}
                  <span>${escapeHtml(modeBadge.label)}</span>
                </span>
                <span class="chip risk-safeRebuildable mono tabular">${escapeHtml(t('history.freedLabel', { size: formatBytes(g.totalFreed) }))}</span>
                <span class="chip chip-neutral tabular">${escapeHtml(t('history.entriesCount', { count: g.entries.length }))}</span>
                <span class="run-card-time" title="${escapeHtml(formatDateTime(g.timestamp))}">
                  ${escapeHtml(formatRelativeTime(g.timestamp))} · ${escapeHtml(formatDateTime(g.timestamp))}
                </span>
              </div>
              <div class="run-card-actions">
                <button
                  type="button"
                  class="btn btn-ghost btn-xs"
                  data-toggle-run="${escapeHtml(g.runId)}"
                  aria-expanded="${isCollapsed ? 'false' : 'true'}"
                >
                  ${renderIcon(isCollapsed ? 'chevronRight' : 'chevronDown', '', 12)}
                  <span>${escapeHtml(isCollapsed ? t('history.expandEntries', { count: g.entries.length }) : t('history.collapseEntries'))}</span>
                </button>
                ${
                  g.hasRestorable
                    ? `<button type="button" class="btn btn-secondary btn-sm" data-undo-run="${escapeHtml(g.runId)}">
                        ${renderIcon('undo', '', 13)}
                        <span>${escapeHtml(t('history.undoRun'))}</span>
                      </button>`
                    : ''
                }
              </div>
            </div>
            ${isCollapsed ? '' : `<div class="run-entries">${entryRows}</div>`}
          </article>
        </div>
      `;
    })
    .join('');

  container.innerHTML = `
    <div class="view-container">
      ${headerHtml}
      ${renderLifetimeSavingsHero(savingsStats, history)}
      <div class="history-timeline">${timelineItemsHtml}</div>
    </div>
  `;

  container.onclick = (e) => {
    if (e.target.closest('[data-history-action="refresh"]')) {
      callbacks.refreshHistory();
      return;
    }
    const toggleBtn = e.target.closest('[data-toggle-run]');
    if (toggleBtn) {
      const runId = toggleBtn.getAttribute('data-toggle-run');
      if (collapsedHistoryRuns.has(runId)) collapsedHistoryRuns.delete(runId);
      else collapsedHistoryRuns.add(runId);
      renderHistory(container, callbacks);
      return;
    }
    const undoBtn = e.target.closest('[data-undo-run]');
    if (undoBtn) {
      const runId = undoBtn.getAttribute('data-undo-run');
      undoBtn.disabled = true;
      undoBtn.textContent = t('history.undoing');
      callbacks.undoRun(runId);
    }
  };
}
