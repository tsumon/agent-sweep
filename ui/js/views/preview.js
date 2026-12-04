// Slide-over Dry-Run Confirmation & Execution Drawer.
import { t, getGuidance, formatSafetyReason } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  middleEllipsis,
  normalizeStrategy
} from '../format.js';
import { getState, setState } from '../state.js';

function statusBadgeClass(status) {
  if (status === 'trashed' || status === 'delegated' || status === 'deleted') return 'risk-safeRebuildable';
  if (status === 'skipped') return 'risk-cautionHistory';
  return 'risk-highRiskExternal';
}

function renderExecutionResults(report) {
  const rows = (report.results || [])
    .map((r) => {
      return `
        <div class="plan-item-row" style="flex-direction:column;gap:6px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%">
            <span class="mono" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(r.path)}">
              ${escapeHtml(middleEllipsis(r.path, 48))}
            </span>
            <div style="display:flex;align-items:center;gap:6px;flex-shrink:0">
              <span class="mono" style="font-size:11.5px;font-weight:600">${escapeHtml(formatBytes(r.freedBytes || 0))}</span>
              <span class="chip ${statusBadgeClass(r.status)}">${escapeHtml(r.status)}</span>
            </div>
          </div>
          ${r.error ? `<div style="font-size:11px;color:var(--danger)">${escapeHtml(r.error)}</div>` : ''}
          ${
            r.cliOutput
              ? `<pre class="cli-preview-box mono" style="margin:0;font-size:11px;color:var(--text-secondary);white-space:pre-wrap">${escapeHtml(r.cliOutput)}</pre>`
              : ''
          }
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
      <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">✕</button>
    </div>

    <div class="drawer-body">
      <div class="hero-card" style="padding:18px;gap:12px">
        <div>
          <div class="hero-kicker">${escapeHtml(t('preview.resultFreed'))}</div>
          <div class="hero-value" style="font-size:32px">${escapeHtml(formatBytes(report.freedBytes || 0, 2))}</div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <span class="chip risk-safeRebuildable">${escapeHtml(t('preview.resultSucceeded', { count: report.succeededCount || 0 }))}</span>
          <span class="chip risk-cautionHistory">${escapeHtml(t('preview.resultSkipped', { count: report.skippedCount || 0 }))}</span>
          ${
            (report.failedCount || 0) > 0
              ? `<span class="chip risk-highRiskExternal">${escapeHtml(t('preview.resultFailed', { count: report.failedCount }))}</span>`
              : ''
          }
        </div>
      </div>

      <div class="plan-item-list">${rows}</div>
    </div>

    <div class="drawer-footer">
      <button type="button" class="btn btn-secondary" data-drawer-action="view-history">
        ${escapeHtml(t('preview.viewHistory'))}
      </button>
      <div style="display:flex;gap:8px">
        <button type="button" class="btn btn-ghost" data-drawer-action="close">${escapeHtml(t('preview.close'))}</button>
        <button type="button" class="btn btn-primary" data-drawer-action="rescan">${escapeHtml(t('preview.rescanNow'))}</button>
      </div>
    </div>
  `;
}

export function renderPreviewDrawer(callbacks) {
  const backdrop = document.getElementById('drawer-backdrop');
  const drawerEl = document.getElementById('preview-drawer');
  const contentEl = document.getElementById('preview-drawer-content');
  if (!backdrop || !drawerEl || !contentEl) return;

  const { drawer } = getState();
  if (!drawer.open) {
    backdrop.classList.add('hidden');
    drawerEl.classList.add('hidden');
    return;
  }

  backdrop.classList.remove('hidden');
  drawerEl.classList.remove('hidden');

  if (drawer.executionReport) {
    contentEl.innerHTML = renderExecutionResults(drawer.executionReport);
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
        <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">✕</button>
      </div>
      <div class="drawer-body" style="align-items:center;justify-content:center">
        <span class="spinner" style="width:24px;height:24px;border-width:2.5px"></span>
        <p style="font-size:13px;color:var(--text-secondary)">${escapeHtml(t('preview.buildingPlan'))}</p>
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
        <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">✕</button>
      </div>
      <div class="drawer-body">
        <div class="banner banner-danger">
          <div class="banner-body">
            <div>
              <p class="banner-title">${escapeHtml(t('preview.planError', { error: drawer.error || 'Unknown error' }))}</p>
            </div>
          </div>
        </div>
      </div>
      <div class="drawer-footer">
        <span></span>
        <button type="button" class="btn btn-secondary" data-drawer-action="close">${escapeHtml(t('preview.close'))}</button>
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
              <div style="min-width:0">
                <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
                  <strong style="font-size:12.5px">${escapeHtml(pi.name)}</strong>
                  <span class="chip risk-${escapeHtml(pi.riskTier)}">${escapeHtml(t('risk.' + (pi.riskTier === 'safeRebuildable' ? 't1Short' : pi.riskTier === 'cautionHistory' ? 't2Short' : 't3Short')))}</span>
                </div>
                <div class="mono" style="font-size:11px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(pi.canonicalPath)}">
                  ${escapeHtml(middleEllipsis(pi.canonicalPath, 54))}
                </div>
                ${
                  pi.safety?.reasons?.[0]
                    ? `<div style="font-size:11px;color:var(--t2-color);margin-top:2px">⚠ ${escapeHtml(formatSafetyReason(pi.safety.reasons[0]).message)}</div>`
                    : ''
                }
              </div>
              <div class="mono" style="font-size:12.5px;font-weight:650;flex-shrink:0">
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
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
                    <strong style="font-size:12px;color:var(--text-primary)">${escapeHtml(pi.name)}</strong>
                    <span class="mono" style="font-size:11.5px;color:var(--text-secondary)">${escapeHtml(formatBytes(pi.size?.reclaimableNowBytes || 0))}</span>
                  </div>
                  <div class="cli-cmd-line">
                    <code>$ ${escapeHtml(cmd)}</code>
                    <button type="button" class="btn btn-ghost btn-xs" data-copy-cmd="${escapeHtml(cmd)}">${escapeHtml(t('preview.copyCmd'))}</button>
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
                <div class="banner banner-info" style="padding:11px 12px">
                  <div class="banner-body">
                    <div>
                      <p class="banner-title">${escapeHtml(guide.title || pi.name)}</p>
                      <p class="banner-text">${escapeHtml(guide.steps)}</p>
                      <div class="mono" style="font-size:11px;color:var(--text-muted);margin-top:4px">${escapeHtml(pi.canonicalPath)}</div>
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
          <p class="banner-title" style="color:var(--danger)">${escapeHtml(t('preview.permanentWarningTitle'))}</p>
          <p class="banner-text">${escapeHtml(t('preview.permanentWarningDesc'))}</p>
        </div>
        <label class="confirm-check-label">
          <input type="checkbox" id="drawer-perm-check" class="checkbox" ${drawer.permanentChecked ? 'checked' : ''} />
          <span>${escapeHtml(t('preview.permanentCheckbox'))}</span>
        </label>
        <div style="display:flex;flex-direction:column;gap:5px">
          <label for="drawer-perm-input" style="font-size:11.5px;font-weight:600;color:var(--text-secondary)">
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
          <span class="mono" style="margin-left:6px;opacity:0.8">SHA-256: ${escapeHtml((plan.planSha256 || '').slice(0, 12))}</span>
        </p>
      </div>
      <button type="button" class="icon-btn" data-drawer-action="close" aria-label="${escapeHtml(t('preview.close'))}">✕</button>
    </div>

    <div class="drawer-body">
      <div class="mode-toggle-grid" role="radiogroup">
        <button type="button" class="mode-option ${!isPermanent ? 'active-trash' : ''}" data-drawer-mode="trash" ${drawer.executing ? 'disabled' : ''}>
          <span class="mode-option-title">
            <span>${escapeHtml(t('preview.modeTrash'))}</span>
            ${!isPermanent ? '<span class="chip risk-safeRebuildable">✓</span>' : ''}
          </span>
          <span class="mode-option-desc">${escapeHtml(t('preview.modeTrashDesc'))}</span>
        </button>

        <button type="button" class="mode-option ${isPermanent ? 'active-permanent' : ''}" data-drawer-mode="permanent" ${drawer.executing ? 'disabled' : ''}>
          <span class="mode-option-title">
            <span>${escapeHtml(t('preview.modePermanent'))}</span>
            ${isPermanent ? '<span class="chip risk-highRiskExternal">!</span>' : ''}
          </span>
          <span class="mode-option-desc">${escapeHtml(t('preview.modePermanentDesc'))}</span>
        </button>
      </div>

      <div class="plan-summary-grid">
        <div class="plan-kpi">
          <div class="plan-kpi-label">${escapeHtml(t('preview.kpiTargets'))}</div>
          <div class="plan-kpi-val mono">${executableCount}</div>
        </div>
        <div class="plan-kpi">
          <div class="plan-kpi-label">${escapeHtml(t('preview.kpiReclaimable'))}</div>
          <div class="plan-kpi-val mono" style="color:var(--t1-color)">${escapeHtml(formatBytes(plan.totalReclaimableBytes || 0, 2))}</div>
        </div>
        <div class="plan-kpi">
          <div class="plan-kpi-label">${escapeHtml(t('preview.kpiShared'))}</div>
          <div class="plan-kpi-val mono">${escapeHtml(formatBytes(plan.totalSharedBytes || 0))} · ${plan.warningCount || 0}⚠</div>
        </div>
      </div>

      ${permanentDangerBox}
      ${executableCount === 0 ? `<div class="banner banner-info"><p class="banner-text">${escapeHtml(t('preview.noExecutableItems'))}</p></div>` : ''}
      ${filesSection}
      ${cliSection}
      ${advisorySection}
    </div>

    <div class="drawer-footer">
      <button type="button" class="btn btn-ghost" data-drawer-action="close" ${drawer.executing ? 'disabled' : ''}>
        ${escapeHtml(t('preview.cancel'))}
      </button>
      <button
        type="button"
        class="btn ${isPermanent ? 'btn-danger' : 'btn-primary'}"
        data-drawer-action="execute"
        ${canExecute ? '' : 'disabled'}
      >
        ${
          drawer.executing
            ? `<span class="spinner" style="border-color:rgba(255,255,255,0.3);border-top-color:#fff"></span><span>${escapeHtml(t('preview.executing'))}</span>`
            : escapeHtml(isPermanent ? t('preview.executePermanent') : t('preview.executeTrash'))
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
