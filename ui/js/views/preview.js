// Slide-over Dry-Run Confirmation Drawer & Celebratory Cleanup Summary.
// Zero inline layout hacks, strict CSP compliant, Tool SVG Badges & Disk Delta Bar.
import { t, getGuidance, formatSafetyReason } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  splitFormattedBytes,
  middleEllipsis,
  normalizeStrategy
} from '../format.js';
import { renderIcon, getItemToolIcon } from '../icons.js';
import { getState, setState } from '../state.js';

function statusBadgeClass(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'trashed' || s === 'delegated' || s === 'deleted') return 'risk-safeRebuildable';
  if (s === 'skipped') return 'risk-cautionHistory';
  if (s === 'restored') return 'chip-neutral';
  return 'risk-highRiskExternal';
}

function localizedResultStatus(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'trashed') return t('preview.statusTrashed');
  if (s === 'deleted') return t('preview.statusDeleted');
  if (s === 'delegated') return t('preview.statusDelegated');
  if (s === 'skipped') return t('preview.statusSkipped');
  if (s === 'restored') return t('preview.statusRestored');
  if (s === 'failed') return t('preview.statusFailed');
  return status || '';
}

function riskShortLabel(riskTier) {
  if (riskTier === 'safeRebuildable') return t('risk.t1Short');
  if (riskTier === 'cautionHistory') return t('risk.t2Short');
  return t('risk.t3Short');
}

function renderDiskDeltaBar(report, doctor) {
  const vol = doctor?.diskVolumes?.[0];
  const freed = Math.max(0, Number(report.freedBytes) || 0);
  if (!vol || !vol.totalBytes || vol.totalBytes <= 0 || freed <= 0) return '';

  const total = vol.totalBytes;
  const beforeFree = Math.max(0, Math.min(total, Number(vol.availableBytes) || 0));
  const afterFree = Math.min(total, beforeFree + freed);
  const usedAfter = Math.max(0, total - afterFree);

  const usedPct = (usedAfter / total) * 100;
  let deltaPct = (freed / total) * 100;
  if (deltaPct < 2.2) deltaPct = 2.2;
  const clampedUsedPct = Math.max(0, Math.min(100 - deltaPct, usedPct));

  return `
    <div class="delta-disk-card">
      <div class="delta-disk-head">
        <span class="delta-disk-title">
          ${renderIcon('hardDrive', '', 13)}
          <span>${escapeHtml(t('preview.deltaTitle'))}</span>
          <span class="delta-vol-name mono">(${escapeHtml(vol.name || vol.mountPoint)})</span>
        </span>
        <span class="chip risk-safeRebuildable mono tabular">${escapeHtml(t('preview.deltaGained', { size: formatBytes(freed, 2) }))}</span>
      </div>
      <div class="delta-bar-track" role="img" aria-label="${escapeHtml(t('preview.deltaTitle'))}">
        <div class="delta-seg-used" style="width:${clampedUsedPct.toFixed(2)}%"></div>
        <div class="delta-seg-freed" style="width:${deltaPct.toFixed(2)}%"></div>
      </div>
      <div class="delta-disk-foot mono tabular">
        <span>${escapeHtml(t('preview.deltaBefore'))}: <strong>${escapeHtml(formatBytes(beforeFree, 1))}</strong></span>
        <span class="delta-arrow" aria-hidden="true">→</span>
        <span class="delta-after-val">${escapeHtml(t('preview.deltaAfter'))}: <strong>${escapeHtml(formatBytes(afterFree, 1))}</strong></span>
      </div>
    </div>
  `;
}

function renderExecutionResults(report, doctor) {
  const freed = Math.max(0, Number(report.freedBytes) || 0);
  const split = splitFormattedBytes(freed, 2);
  const headline =
    freed > 0
      ? t('preview.celebrateHeadline', { size: `${split.value} ${split.unit}` })
      : t('preview.celebrateHeadlineZero');

  const rows = (report.results || [])
    .map((r) => {
      return `
        <div class="plan-item-row plan-result-row">
          <div class="plan-result-top">
            <span class="plan-result-path mono" title="${escapeHtml(r.path)}">
              ${escapeHtml(middleEllipsis(r.path, 46))}
            </span>
            <div class="plan-result-meta">
              <span class="plan-result-bytes mono tabular">${escapeHtml(formatBytes(r.freedBytes || 0))}</span>
              <span class="chip ${statusBadgeClass(r.status)}">${escapeHtml(localizedResultStatus(r.status))}</span>
            </div>
          </div>
          ${r.error ? `<div class="plan-result-error">${escapeHtml(r.error)}</div>` : ''}
          ${r.cliOutput ? `<pre class="cli-preview-box cli-output-pre mono">${escapeHtml(r.cliOutput)}</pre>` : ''}
        </div>
      `;
    })
    .join('');

  return `
    <div class="drawer-header">
      <div>
        <h2 id="drawer-title" class="drawer-title">${escapeHtml(t('preview.resultTitle'))}</h2>
        <p class="drawer-subtitle mono">${escapeHtml(report.runId)}</p>
      </div>
      <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">
        ${renderIcon('x', '', 15)}
      </button>
    </div>

    <div class="drawer-body">
      <div class="celebrate-card">
        <div class="celebrate-badge anim-celebrate-pop" aria-hidden="true">
          <svg viewBox="0 0 64 64" width="60" height="60" fill="none">
            <circle cx="32" cy="32" r="28" class="celebrate-ring-bg" />
            <circle
              cx="32"
              cy="32"
              r="24"
              class="celebrate-ring-stroke anim-ring-draw"
              style="--ring-circumference:151;--ring-target-offset:0"
              stroke-dasharray="151 151"
              transform="rotate(-90 32 32)"
            />
            <polyline
              points="21 33 28.5 40.5 43.5 24.5"
              class="celebrate-check-stroke anim-check-draw"
            />
          </svg>
        </div>

        <div class="celebrate-kicker">${escapeHtml(t('preview.resultFreed'))}</div>
        <div class="celebrate-headline tabular">${escapeHtml(headline)}</div>

        <div class="celebrate-pills">
          <span class="chip risk-safeRebuildable tabular">${escapeHtml(t('preview.resultSucceeded', { count: report.succeededCount || 0 }))}</span>
          <span class="chip risk-cautionHistory tabular">${escapeHtml(t('preview.resultSkipped', { count: report.skippedCount || 0 }))}</span>
          ${
            (report.failedCount || 0) > 0
              ? `<span class="chip risk-highRiskExternal tabular">${escapeHtml(t('preview.resultFailed', { count: report.failedCount }))}</span>`
              : ''
          }
        </div>

        ${renderDiskDeltaBar(report, doctor)}
      </div>

      <div class="plan-item-list">${rows}</div>
    </div>

    <div class="drawer-footer">
      <button type="button" class="btn btn-secondary btn-sm" data-drawer-action="view-history">
        ${renderIcon('history', '', 14)}
        <span>${escapeHtml(t('preview.viewHistory'))}</span>
      </button>
      <div class="drawer-footer-group">
        <button type="button" class="btn btn-ghost btn-sm" data-drawer-action="rescan">
          ${renderIcon('rescan', '', 13)}
          <span>${escapeHtml(t('preview.rescanNow'))}</span>
        </button>
        <button type="button" class="btn btn-primary btn-sm" data-drawer-action="close">
          ${escapeHtml(t('preview.done'))}
        </button>
      </div>
    </div>
  `;
}

export function renderPreviewDrawer(callbacks) {
  const backdrop = document.getElementById('drawer-backdrop');
  const drawerEl = document.getElementById('preview-drawer');
  const contentEl = document.getElementById('preview-drawer-content');
  if (!backdrop || !drawerEl || !contentEl) return;

  const { drawer, inspector, doctor } = getState();
  if (!drawer.open) {
    drawerEl.classList.add('hidden');
    if (!inspector?.open) {
      backdrop.classList.add('hidden');
    }
    return;
  }

  backdrop.classList.remove('hidden');
  drawerEl.classList.remove('hidden');

  if (drawer.executionReport) {
    contentEl.innerHTML = renderExecutionResults(drawer.executionReport, doctor);
    bindDrawerEvents(contentEl, callbacks);
    return;
  }

  if (drawer.loading) {
    contentEl.innerHTML = `
      <div class="drawer-header">
        <div>
          <h2 id="drawer-title" class="drawer-title">${escapeHtml(t('preview.title'))}</h2>
          <p class="drawer-subtitle">${escapeHtml(t('preview.buildingPlan'))}</p>
        </div>
        <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">
          ${renderIcon('x', '', 15)}
        </button>
      </div>
      <div class="drawer-body drawer-loading-body">
        <span class="spinner spinner-lg" aria-hidden="true"></span>
        <p class="drawer-loading-text">${escapeHtml(t('preview.buildingPlan'))}</p>
      </div>
    `;
    bindDrawerEvents(contentEl, callbacks);
    return;
  }

  const plan = drawer.plan;
  if (drawer.error || !plan) {
    contentEl.innerHTML = `
      <div class="drawer-header">
        <div>
          <h2 id="drawer-title" class="drawer-title">${escapeHtml(t('preview.title'))}</h2>
        </div>
        <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">
          ${renderIcon('x', '', 15)}
        </button>
      </div>
      <div class="drawer-body">
        <div class="banner banner-danger">
          <div class="banner-body">
            <span class="banner-icon" aria-hidden="true">${renderIcon('xCircle', '', 16)}</span>
            <div>
              <p class="banner-title">${escapeHtml(t('preview.planError', { error: drawer.error || 'Unknown error' }))}</p>
            </div>
          </div>
        </div>
      </div>
      <div class="drawer-footer">
        <span></span>
        <button type="button" class="btn btn-secondary btn-sm" data-drawer-action="close">${escapeHtml(t('preview.close'))}</button>
      </div>
    `;
    bindDrawerEvents(contentEl, callbacks);
    return;
  }

  const fileItems = [];
  const cliItems = [];
  const advisoryItems = [];

  for (const pi of plan.items || []) {
    if (pi.safety?.status === 'block') continue;
    const strat = normalizeStrategy(pi.strategy);
    if (strat.kind === 'delegateCli') cliItems.push({ ...pi, _strat: strat });
    else if (strat.kind === 'vacuumOffline' || strat.kind === 'advisoryOnly') {
      advisoryItems.push({ ...pi, _strat: strat });
    } else {
      fileItems.push({ ...pi, _strat: strat });
    }
  }

  const executableCount = fileItems.length + cliItems.length;
  const isPermanent = drawer.mode === 'permanent';
  const permanentConfirmed =
    !isPermanent ||
    (drawer.permanentChecked && drawer.permanentPhrase.trim().toUpperCase() === 'DELETE');
  const canExecute = executableCount > 0 && permanentConfirmed && !drawer.executing;

  const filesSection =
    fileItems.length > 0
      ? `
      <section>
        <h3 class="plan-section-title">${escapeHtml(t('preview.sectionFiles', { count: fileItems.length }))}</h3>
        <div class="plan-item-list">
          ${fileItems
            .map(
              (pi) => `
            <div class="plan-item-row">
              <div class="plan-item-left">
                ${getItemToolIcon({ ruleId: pi.ruleId, name: pi.name, path: pi.canonicalPath }, 'tool-badge-sm')}
                <div class="plan-item-copy">
                  <div class="plan-item-head">
                    <strong class="plan-item-name">${escapeHtml(pi.name)}</strong>
                    <span class="chip risk-${escapeHtml(pi.riskTier)}">${escapeHtml(riskShortLabel(pi.riskTier))}</span>
                  </div>
                  <div class="plan-item-path mono" title="${escapeHtml(pi.canonicalPath)}">
                    ${escapeHtml(middleEllipsis(pi.canonicalPath, 50))}
                  </div>
                  ${
                    pi.safety?.reasons?.[0]
                      ? `<div class="plan-item-warn">
                          ${renderIcon('alertTriangle', '', 12)}
                          <span>${escapeHtml(formatSafetyReason(pi.safety.reasons[0]).message)}</span>
                        </div>`
                      : ''
                  }
                </div>
              </div>
              <div class="plan-item-bytes mono tabular">
                ${escapeHtml(formatBytes(pi.size?.reclaimableNowBytes || 0))}
              </div>
            </div>
          `
            )
            .join('')}
        </div>
      </section>
    `
      : '';

  const cliSection =
    cliItems.length > 0
      ? `
      <section>
        <h3 class="plan-section-title">${escapeHtml(t('preview.sectionCli', { count: cliItems.length }))}</h3>
        <div class="plan-item-list">
          ${cliItems
            .map((pi) => {
              const cmd = pi._strat.previewCmd || [pi._strat.program, ...(pi._strat.args || [])].join(' ');
              return `
                <div class="cli-preview-box">
                  <div class="cli-preview-head">
                    <div class="cli-preview-title">
                      ${getItemToolIcon({ ruleId: pi.ruleId, name: pi.name, path: pi.canonicalPath }, 'tool-badge-sm')}
                      <strong class="cli-item-name">${escapeHtml(pi.name)}</strong>
                    </div>
                    <span class="cli-item-bytes mono tabular">${escapeHtml(formatBytes(pi.size?.reclaimableNowBytes || 0))}</span>
                  </div>
                  <div class="cli-cmd-line">
                    <code>$ ${escapeHtml(cmd)}</code>
                    <button type="button" class="btn btn-ghost btn-xs" data-copy-cmd="${escapeHtml(cmd)}">
                      ${renderIcon('copy', '', 12)}
                      <span>${escapeHtml(t('preview.copyCmd'))}</span>
                    </button>
                  </div>
                </div>
              `;
            })
            .join('')}
        </div>
      </section>
    `
      : '';

  const advisorySection =
    advisoryItems.length > 0
      ? `
      <section>
        <h3 class="plan-section-title">${escapeHtml(t('preview.sectionAdvisory', { count: advisoryItems.length }))}</h3>
        <div class="advisory-stack">
          ${advisoryItems
            .map((pi) => {
              const guide = getGuidance(pi._strat.guidanceKey);
              return `
                <div class="banner banner-info banner-compact">
                  <div class="banner-body">
                    <span class="banner-icon" aria-hidden="true">${renderIcon(pi._strat.kind === 'vacuumOffline' ? 'database' : 'hardDrive', '', 15)}</span>
                    <div>
                      <p class="banner-title">${escapeHtml(guide.title || pi.name)}</p>
                      <p class="banner-text">${escapeHtml(guide.steps)}</p>
                      <div class="advisory-path-line mono">${escapeHtml(pi.canonicalPath)}</div>
                    </div>
                  </div>
                </div>
              `;
            })
            .join('')}
        </div>
      </section>
    `
      : '';

  const permanentDangerBox = isPermanent
    ? `
      <div class="permanent-confirm-box">
        <div>
          <p class="banner-title banner-title-danger">${escapeHtml(t('preview.permanentWarningTitle'))}</p>
          <p class="banner-text">${escapeHtml(t('preview.permanentWarningDesc'))}</p>
        </div>
        <label class="confirm-check-label">
          <input type="checkbox" id="drawer-perm-check" class="checkbox" ${drawer.permanentChecked ? 'checked' : ''} />
          <span>${escapeHtml(t('preview.permanentCheckbox'))}</span>
        </label>
        <div class="perm-input-group">
          <label for="drawer-perm-input" class="perm-input-label">
            ${escapeHtml(t('preview.permanentInputLabel'))}
          </label>
          <input
            type="text"
            id="drawer-perm-input"
            class="input mono"
            value="${escapeHtml(drawer.permanentPhrase)}"
            placeholder="DELETE"
            autocomplete="off"
          />
        </div>
      </div>
    `
    : '';

  // Keep focus on #drawer-perm-input if typing
  const existingPermInput = contentEl.querySelector('#drawer-perm-input');
  const hadPermFocus = existingPermInput && document.activeElement === existingPermInput;
  const permCaret = hadPermFocus ? existingPermInput.selectionStart : null;

  contentEl.innerHTML = `
    <div class="drawer-header">
      <div>
        <h2 id="drawer-title" class="drawer-title">${escapeHtml(t('preview.title'))}</h2>
        <p class="drawer-subtitle">
          ${escapeHtml(t('preview.subtitle'))}
          <span class="plan-sha-pill mono">SHA-256: ${escapeHtml((plan.planSha256 || '').slice(0, 12))}</span>
        </p>
      </div>
      <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">
        ${renderIcon('x', '', 15)}
      </button>
    </div>

    <div class="drawer-body">
      <div class="mode-toggle-grid" role="radiogroup">
        <button type="button" class="mode-option ${!isPermanent ? 'active-trash' : ''}" data-drawer-mode="trash" ${drawer.executing ? 'disabled' : ''}>
          <span class="mode-option-title">
            <span class="mode-option-head-left">${renderIcon('trash', '', 14)}<span>${escapeHtml(t('preview.modeTrash'))}</span></span>
            ${!isPermanent ? `<span class="chip risk-safeRebuildable">${renderIcon('check', '', 11)}</span>` : ''}
          </span>
          <span class="mode-option-desc">${escapeHtml(t('preview.modeTrashDesc'))}</span>
        </button>

        <button type="button" class="mode-option ${isPermanent ? 'active-permanent' : ''}" data-drawer-mode="permanent" ${drawer.executing ? 'disabled' : ''}>
          <span class="mode-option-title">
            <span class="mode-option-head-left">${renderIcon('alertTriangle', '', 14)}<span>${escapeHtml(t('preview.modePermanent'))}</span></span>
            ${isPermanent ? `<span class="chip risk-highRiskExternal">${renderIcon('alertTriangle', '', 11)}</span>` : ''}
          </span>
          <span class="mode-option-desc">${escapeHtml(t('preview.modePermanentDesc'))}</span>
        </button>
      </div>

      <div class="plan-summary-grid">
        <div class="plan-kpi">
          <div class="plan-kpi-label">${escapeHtml(t('preview.kpiTargets'))}</div>
          <div class="plan-kpi-val mono tabular">${executableCount}</div>
        </div>
        <div class="plan-kpi">
          <div class="plan-kpi-label">${escapeHtml(t('preview.kpiReclaimable'))}</div>
          <div class="plan-kpi-val plan-kpi-emerald mono tabular">${escapeHtml(formatBytes(plan.totalReclaimableBytes || 0, 2))}</div>
        </div>
        <div class="plan-kpi">
          <div class="plan-kpi-label">${escapeHtml(t('preview.kpiShared'))}</div>
          <div class="plan-kpi-val mono tabular">${escapeHtml(formatBytes(plan.totalSharedBytes || 0))} · ${plan.warningCount || 0}</div>
        </div>
      </div>

      ${permanentDangerBox}
      ${executableCount === 0 ? `<div class="banner banner-info banner-compact"><p class="banner-text">${escapeHtml(t('preview.noExecutableItems'))}</p></div>` : ''}
      ${filesSection}
      ${cliSection}
      ${advisorySection}
    </div>

    <div class="drawer-footer">
      <button type="button" class="btn btn-ghost btn-sm" data-drawer-action="close" ${drawer.executing ? 'disabled' : ''}>
        ${escapeHtml(t('preview.cancel'))}
      </button>
      <button
        type="button"
        class="btn ${isPermanent ? 'btn-danger' : 'btn-primary'} btn-sm"
        data-drawer-action="execute"
        ${canExecute ? '' : 'disabled'}
      >
        ${
          drawer.executing
            ? `<span class="spinner spinner-inverse" aria-hidden="true"></span><span>${escapeHtml(t('preview.executing'))}</span>`
            : `${renderIcon(isPermanent ? 'alertTriangle' : 'trash', '', 14)}<span>${escapeHtml(isPermanent ? t('preview.executePermanent') : t('preview.executeTrash'))}</span>`
        }
      </button>
    </div>
  `;

  if (hadPermFocus) {
    const newInput = contentEl.querySelector('#drawer-perm-input');
    if (newInput) {
      newInput.focus();
      if (permCaret !== null) newInput.setSelectionRange(permCaret, permCaret);
    }
  }

  bindDrawerEvents(contentEl, callbacks);
}

function bindDrawerEvents(contentEl, callbacks) {
  const permCheck = contentEl.querySelector('#drawer-perm-check');
  permCheck?.addEventListener('change', (e) => {
    setState({ drawer: { ...getState().drawer, permanentChecked: e.target.checked } }, 'drawer');
  });

  const permInput = contentEl.querySelector('#drawer-perm-input');
  permInput?.addEventListener('input', (e) => {
    setState({ drawer: { ...getState().drawer, permanentPhrase: e.target.value } }, 'drawer');
  });

  contentEl.onclick = async (e) => {
    const copyBtn = e.target.closest('[data-copy-cmd]');
    if (copyBtn) {
      const cmd = copyBtn.getAttribute('data-copy-cmd');
      try {
        await navigator.clipboard.writeText(cmd);
        callbacks.showToast(t('preview.copiedToast'), 'info');
      } catch {
        callbacks.showToast(cmd, 'info');
      }
      return;
    }

    const modeBtn = e.target.closest('[data-drawer-mode]');
    if (modeBtn) {
      const nextMode = modeBtn.getAttribute('data-drawer-mode');
      if (nextMode !== getState().drawer.mode) {
        callbacks.rebuildPlan(nextMode);
      }
      return;
    }

    const actBtn = e.target.closest('[data-drawer-action]');
    if (!actBtn) return;
    const action = actBtn.getAttribute('data-drawer-action');
    if (action === 'close') callbacks.closePreview();
    else if (action === 'execute') callbacks.executeCurrentPlan();
    else if (action === 'view-history') {
      callbacks.closePreview();
      callbacks.navigate('history');
    } else if (action === 'rescan') {
      callbacks.closePreview();
      callbacks.runScan();
    }
  };
}
