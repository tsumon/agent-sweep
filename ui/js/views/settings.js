// Settings (Scan Roots, Active-Days Slider, Whitelist, Categories, Appearance, Doctor)
// AND Audit History & Undo Restore views.
import { t, formatDoctorNotice } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  formatRelativeTime,
  formatDateTime,
  middleEllipsis
} from '../format.js';
import { CATEGORY_ORDER, getState } from '../state.js';

// ============================================================================
// 1. SETTINGS & SYSTEM DOCTOR VIEW
// ============================================================================
export function renderSettings(container, callbacks) {
  const { config, doctor } = getState();
  const scanRoots = config.scanRoots || [];
  const whitelistPaths = config.whitelistPaths || [];
  const whitelistGlobs = config.whitelistGlobs || [];
  const enabledSet = new Set(config.enabledCategories || CATEGORY_ORDER);

  const rootsHtml =
    scanRoots.length > 0
      ? scanRoots
          .map(
            (root, idx) => `
          <div class="path-item">
            <span class="path-item-text mono" title="${escapeHtml(root)}">${escapeHtml(root)}</span>
            <button type="button" class="btn btn-ghost btn-xs" data-remove-root="${idx}">${escapeHtml(t('settings.removeBtn'))}</button>
          </div>
        `
          )
          .join('')
      : `<div style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('settings.emptyList'))}</div>`;

  const wlPathsHtml =
    whitelistPaths.length > 0
      ? whitelistPaths
          .map(
            (p, idx) => `
          <div class="path-item">
            <span class="path-item-text mono" title="${escapeHtml(p)}">${escapeHtml(p)}</span>
            <button type="button" class="btn btn-ghost btn-xs" data-remove-wl-path="${idx}">${escapeHtml(t('settings.removeBtn'))}</button>
          </div>
        `
          )
          .join('')
      : `<div style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('settings.emptyList'))}</div>`;

  const wlGlobsHtml =
    whitelistGlobs.length > 0
      ? whitelistGlobs
          .map(
            (g, idx) => `
          <div class="path-item">
            <span class="path-item-text mono">${escapeHtml(g)}</span>
            <button type="button" class="btn btn-ghost btn-xs" data-remove-wl-glob="${idx}">${escapeHtml(t('settings.removeBtn'))}</button>
          </div>
        `
          )
          .join('')
      : `<div style="font-size:12px;color:var(--text-muted)">${escapeHtml(t('settings.emptyList'))}</div>`;

  const catTogglesHtml = CATEGORY_ORDER.map(
    (cat) => `
    <div class="toggle-row">
      <div style="display:flex;align-items:center;gap:9px;min-width:0">
        <span class="cat-dot cat-${cat}" style="background:var(--cat-color)"></span>
        <div style="min-width:0">
          <div style="font-weight:600;font-size:13px">${escapeHtml(t('categories.' + cat))}</div>
          <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(t('categories.' + cat + 'Desc'))}</div>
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
        <strong class="mono">${escapeHtml(tool.name)}</strong>
        ${tool.version ? `<span class="mono" style="color:var(--text-muted)">${escapeHtml(tool.version)}</span>` : ''}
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
            <span class="disk-widget-name">${escapeHtml(vol.name || vol.mountPoint)} <span class="mono" style="color:var(--text-muted);font-weight:400">(${escapeHtml(vol.mountPoint)})</span></span>
            <span class="disk-widget-free mono">${pct}%</span>
          </div>
          <div class="disk-bar"><div class="disk-bar-fill" style="width:${pct}%"></div></div>
          <div class="disk-widget-sub mono">${escapeHtml(t('settings.volumeFree', { avail: formatBytes(vol.availableBytes), total: formatBytes(vol.totalBytes) }))}</div>
        </div>
      `;
    })
    .join('');

  const noticesHtml = (doctor?.notices || [])
    .map((n) => {
      const localized = formatDoctorNotice(n);
      return `
      <div class="banner ${n.severity === 'warn' ? 'banner-warn' : 'banner-info'}" style="padding:10px 12px">
        <div class="banner-body">
          <div>
            <p class="banner-title">${escapeHtml(localized.title)}</p>
            <p class="banner-text">${escapeHtml(localized.detail)}</p>
          </div>
        </div>
      </div>
    `;
    })
    .join('');

  container.innerHTML = `
    <div class="view-container">
      <div class="settings-grid">
        <!-- Scan Roots -->
        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${escapeHtml(t('settings.scanRootsTitle'))}</h2>
              <p class="card-subtitle">${escapeHtml(t('settings.scanRootsDesc'))}</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="pick-root">
              ${escapeHtml(t('settings.addFolder'))}
            </button>
          </div>
          <div class="path-list">${rootsHtml}</div>
          <div class="inline-add-row">
            <input type="text" id="input-add-root" class="input mono" placeholder="${escapeHtml(t('settings.addPathPlaceholder'))}" />
            <button type="button" class="btn btn-primary btn-sm" data-settings-action="add-root-text">${escapeHtml(t('settings.addBtn'))}</button>
          </div>
        </section>

        <!-- Active-Days Threshold -->
        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${escapeHtml(t('settings.activeDaysTitle'))}</h2>
              <p class="card-subtitle">${escapeHtml(t('settings.activeDaysDesc'))}</p>
            </div>
          </div>
          <div class="slider-wrap">
            <div class="slider-header">
              <span style="font-size:12px;color:var(--text-secondary)">1d — 90d</span>
              <span id="active-days-readout" class="slider-value mono">${escapeHtml(t('settings.activeDaysUnit', { days: config.activeDaysThreshold }))}</span>
            </div>
            <input
              type="range"
              id="slider-active-days"
              class="range-slider"
              min="1"
              max="90"
              step="1"
              value="${Number(config.activeDaysThreshold) || 7}"
            />
            <div class="pill-group">
              ${[3, 7, 14, 30, 60]
                .map(
                  (d) => `
                <button type="button" class="filter-pill ${config.activeDaysThreshold === d ? 'active' : ''}" data-preset-days="${d}">
                  ${d}d
                </button>
              `
                )
                .join('')}
            </div>
          </div>
        </section>

        <!-- Whitelist Paths & Globs -->
        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${escapeHtml(t('settings.whitelistTitle'))}</h2>
              <p class="card-subtitle">${escapeHtml(t('settings.whitelistDesc'))}</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="pick-wl-path">
              ${escapeHtml(t('settings.addFolder'))}
            </button>
          </div>
          <div style="display:flex;flex-direction:column;gap:14px">
            <div>
              <h3 class="plan-section-title">${escapeHtml(t('settings.whitelistPaths'))}</h3>
              <div class="path-list">${wlPathsHtml}</div>
              <div class="inline-add-row">
                <input type="text" id="input-add-wl-path" class="input mono" placeholder="${escapeHtml(t('settings.addPathPlaceholder'))}" />
                <button type="button" class="btn btn-secondary btn-sm" data-settings-action="add-wl-path-text">${escapeHtml(t('settings.addBtn'))}</button>
              </div>
            </div>
            <div>
              <h3 class="plan-section-title">${escapeHtml(t('settings.whitelistGlobs'))}</h3>
              <div class="path-list">${wlGlobsHtml}</div>
              <div class="inline-add-row">
                <input type="text" id="input-add-wl-glob" class="input mono" placeholder="${escapeHtml(t('settings.globPlaceholder'))}" />
                <button type="button" class="btn btn-secondary btn-sm" data-settings-action="add-wl-glob-text">${escapeHtml(t('settings.addBtn'))}</button>
              </div>
            </div>
          </div>
        </section>

        <!-- Categories & Appearance -->
        <section class="card" style="display:flex;flex-direction:column;gap:18px">
          <div>
            <div class="card-header" style="margin-bottom:10px">
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.categoriesTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.categoriesDesc'))}</p>
              </div>
            </div>
            <div class="toggle-list">${catTogglesHtml}</div>
          </div>

          <div style="padding-top:14px;border-top:1px solid var(--border-subtle)">
            <div class="card-header" style="margin-bottom:10px">
              <div>
                <h2 class="card-title">${escapeHtml(t('settings.appearanceTitle'))}</h2>
                <p class="card-subtitle">${escapeHtml(t('settings.appearanceDesc'))}</p>
              </div>
            </div>
            <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px">
              <div>
                <label for="select-lang" style="display:block;font-size:11.5px;color:var(--text-secondary);margin-bottom:5px">${escapeHtml(t('settings.languageLabel'))}</label>
                <select id="select-lang" class="select" style="width:100%">
                  <option value="auto" ${config.language === 'auto' ? 'selected' : ''}>${escapeHtml(t('settings.langAuto'))}</option>
                  <option value="zh-CN" ${config.language === 'zh-CN' ? 'selected' : ''}>简体中文</option>
                  <option value="en" ${config.language === 'en' ? 'selected' : ''}>English</option>
                </select>
              </div>
              <div>
                <label for="select-theme" style="display:block;font-size:11.5px;color:var(--text-secondary);margin-bottom:5px">${escapeHtml(t('settings.themeLabel'))}</label>
                <select id="select-theme" class="select" style="width:100%">
                  <option value="system" ${config.theme === 'system' ? 'selected' : ''}>${escapeHtml(t('settings.themeSystem'))}</option>
                  <option value="dark" ${config.theme === 'dark' ? 'selected' : ''}>${escapeHtml(t('settings.themeDark'))}</option>
                  <option value="light" ${config.theme === 'light' ? 'selected' : ''}>${escapeHtml(t('settings.themeLight'))}</option>
                </select>
              </div>
            </div>
          </div>
        </section>

        <!-- System Doctor Diagnostics Card -->
        <section class="card settings-card-full">
          <div class="card-header">
            <div>
              <h2 class="card-title">${escapeHtml(t('settings.doctorTitle'))}</h2>
              <p class="card-subtitle">${escapeHtml(t('settings.doctorDesc'))}</p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" data-settings-action="refresh-doctor">
              ${escapeHtml(t('settings.refreshDoctor'))}
            </button>
          </div>

          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin-bottom:14px">
            <div class="disk-widget">
              <div class="disk-widget-row">
                <span class="disk-widget-name">${escapeHtml(t('settings.osPlatform'))}</span>
                <span class="mono" style="color:var(--accent);font-weight:600">${escapeHtml(doctor ? `${doctor.os} / ${doctor.arch}` : '—')}</span>
              </div>
              <div class="disk-widget-row" style="margin-top:6px;align-items:center">
                <span style="color:var(--text-secondary)">${escapeHtml(t('settings.fdaStatus'))}</span>
                <div style="display:flex;align-items:center;gap:6px">${fdaBadge}</div>
              </div>
            </div>
            ${volumesHtml}
          </div>

          <div style="margin-bottom:14px">
            <h3 class="plan-section-title">${escapeHtml(t('settings.cliTools'))}</h3>
            <div class="tools-grid">${toolsHtml || '<span style="font-size:12px;color:var(--text-muted)">—</span>'}</div>
          </div>

          ${
            noticesHtml
              ? `<div>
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
    const val = Number(e.target.value);
    if (readout) readout.textContent = t('settings.activeDaysUnit', { days: val });
  });
  slider?.addEventListener('change', (e) => {
    const val = Math.min(90, Math.max(1, Number(e.target.value) || 7));
    callbacks.updateConfig({ activeDaysThreshold: val });
  });

  const langSel = container.querySelector('#select-lang');
  langSel?.addEventListener('change', (e) => {
    callbacks.changeLanguage(e.target.value);
  });

  const themeSel = container.querySelector('#select-theme');
  themeSel?.addEventListener('change', (e) => {
    callbacks.changeTheme(e.target.value);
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
// 2. HISTORY & UNDO VIEW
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

export function renderHistory(container, callbacks) {
  const { history } = getState();

  const headerHtml = `
    <div class="card-header" style="margin-bottom:0">
      <div>
        <h2 class="card-title">${escapeHtml(t('history.title'))}</h2>
        <p class="card-subtitle">${escapeHtml(t('history.subtitle'))}</p>
      </div>
      <button type="button" class="btn btn-secondary btn-sm" data-history-action="refresh">
        ${escapeHtml(t('history.refresh'))}
      </button>
    </div>
  `;

  if (!history || history.length === 0) {
    container.innerHTML = `
      <div class="view-container">
        ${headerHtml}
        <div class="empty-state">
          <div class="empty-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <path d="M3 12a9 9 0 1 0 2.6-6.4L3 8" /><polyline points="3 3 3 8 8 8" /><polyline points="12 7 12 12 15 14" />
            </svg>
          </div>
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

  const runCardsHtml = Array.from(groups.values())
    .map((g) => {
      const entryRows = g.entries
        .map((e) => {
          const badge = historyStatusBadge(e.status);
          return `
            <div class="run-entry-row">
              <div style="min-width:0">
                <div class="mono" style="color:var(--text-primary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(e.path)}">
                  ${escapeHtml(middleEllipsis(e.path, 72))}
                </div>
                <div style="font-size:11px;color:var(--text-muted)">
                  ${escapeHtml(e.ruleId || e.action || '')}
                  ${e.trashedLocation ? ` · Trash: <span class="mono">${escapeHtml(middleEllipsis(e.trashedLocation, 44))}</span>` : ''}
                  ${e.error ? ` · <span style="color:var(--danger)">${escapeHtml(e.error)}</span>` : ''}
                </div>
              </div>
              <span class="chip ${badge.cls}">${escapeHtml(badge.label)}</span>
              <span class="mono" style="font-weight:600;color:var(--text-primary)">${escapeHtml(formatBytes(e.freedBytes || 0))}</span>
              <span style="color:var(--text-muted);white-space:nowrap">${escapeHtml(formatDateTime(e.timestamp))}</span>
            </div>
          `;
        })
        .join('');

      return `
        <article class="run-card">
          <div class="run-card-head">
            <div class="run-card-meta">
              <strong class="mono" style="font-size:13px">${escapeHtml(t('history.runId'))} ${escapeHtml(g.runId)}</strong>
              <span class="chip risk-safeRebuildable mono">${escapeHtml(t('history.freedLabel', { size: formatBytes(g.totalFreed) }))}</span>
              <span class="chip chip-neutral">${escapeHtml(t('history.entriesCount', { count: g.entries.length }))}</span>
              <span style="font-size:12px;color:var(--text-muted)" title="${escapeHtml(formatDateTime(g.timestamp))}">
                ${escapeHtml(formatRelativeTime(g.timestamp))}
              </span>
            </div>
            <div>
              ${
                g.hasRestorable
                  ? `<button type="button" class="btn btn-secondary btn-sm" data-undo-run="${escapeHtml(g.runId)}">
                      ${escapeHtml(t('history.undoRun'))}
                    </button>`
                  : ''
              }
            </div>
          </div>
          <div class="run-entries">${entryRows}</div>
        </article>
      `;
    })
    .join('');

  container.innerHTML = `
    <div class="view-container">
      ${headerHtml}
      <div style="display:flex;flex-direction:column;gap:14px">${runCardsHtml}</div>
    </div>
  `;

  container.onclick = (e) => {
    if (e.target.closest('[data-history-action="refresh"]')) {
      callbacks.refreshHistory();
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
