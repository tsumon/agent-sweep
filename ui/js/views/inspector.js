// Slide-Over Item Detail Inspector Drawer:
// Honest Storage Breakdown, Visual 7-Stage Fail-Closed Safety Checklist,
// Top Largest Sub-Files/Dirs Tree, CLI/Compaction Strategy, and Quick Actions.
import { t, getGuidance, formatSafetyReason } from '../i18n.js';
import {
  escapeHtml,
  formatBytes,
  formatCount,
  formatRelativeTime,
  formatDateTime,
  normalizeStrategy
} from '../format.js';
import { renderIcon, getItemToolIcon } from '../icons.js';
import { getState, isItemBlocked, toggleItemSelection } from '../state.js';

const SAFETY_STAGES_META = [
  {
    stage: 1,
    key: 'path_containment',
    nameKey: 'inspector.stage1Name',
    descKey: 'inspector.stage1Desc',
    codes: new Set([
      'symlink_escape',
      'symlink_target',
      'macos_sip_or_immutable',
      'cloud_placeholder',
      'invalid_path',
      'path_traversal',
      'relative_path',
      'parent_canonicalize_failed',
      'root_canonicalize_failed',
      'metadata_error'
    ])
  },
  {
    stage: 2,
    key: 'system_credentials',
    nameKey: 'inspector.stage2Name',
    descKey: 'inspector.stage2Desc',
    codes: new Set([
      'forbidden_system_root',
      'forbidden_home_root',
      'forbidden_sensitive_home_dir',
      'forbidden_home_container',
      'root_self_target',
      'protected_credential',
      'embedded_protected_credential'
    ])
  },
  {
    stage: 3,
    key: 'user_whitelist',
    nameKey: 'inspector.stage3Name',
    descKey: 'inspector.stage3Desc',
    codes: new Set(['whitelisted_path', 'whitelisted_glob', 'whitelisted', 'ignore_sentinel'])
  },
  {
    stage: 4,
    key: 'activity_floor',
    nameKey: 'inspector.stage4Name',
    descKey: 'inspector.stage4Desc',
    codes: new Set([
      'live_agent_session',
      'active_session_floor',
      'recently_active_agent_data',
      'active_project',
      'recently_active',
      'caution_history'
    ])
  },
  {
    stage: 5,
    key: 'git_integrity',
    nameKey: 'inspector.stage5Name',
    descKey: 'inspector.stage5Desc',
    codes: new Set([
      'git_index_lock',
      'git_dirty_worktree',
      'dirty_git_worktree',
      'git_unpushed_commits',
      'unpushed_git_commits',
      'git_in_progress_op',
      'git_worktree_locked',
      'git_unborn_head',
      'git_unreachable_head',
      'git_stash_present',
      'git_error',
      'worktree_clean_pushed'
    ])
  },
  {
    stage: 6,
    key: 'process_locks',
    nameKey: 'inspector.stage6Name',
    descKey: 'inspector.stage6Desc',
    codes: new Set([
      'active_process',
      'process_running',
      'process_cwd_lock',
      'process_cmdline_lock',
      'windows_file_lock',
      'locked_file',
      'active_sqlite_wal',
      'sqlite_wal_active',
      'lockfile_present',
      'live_pid_lock'
    ])
  },
  {
    stage: 7,
    key: 'strategy_integrity',
    nameKey: 'inspector.stage7Name',
    descKey: 'inspector.stage7Desc',
    codes: new Set([
      'stale_target',
      'recycle_bin_disabled',
      'recycle_bin_capacity_exceeded',
      'recycle_bin_unsupported',
      'high_risk_model',
      'large_llm_weight',
      'sparse_vm_disk',
      'advisory_only'
    ])
  }
];

const WARN_ONLY_CODES = new Set([
  'recently_active_agent_data',
  'caution_history',
  'worktree_clean_pushed',
  'high_risk_model',
  'large_llm_weight',
  'sparse_vm_disk',
  'advisory_only',
  'active_sqlite_wal',
  'sqlite_wal_active'
]);

function normalizeStageStatus(raw) {
  const s = String(raw || '').toLowerCase();
  if (s === 'block' || s === 'blocked' || s === 'fail') return 'block';
  if (s === 'warn' || s === 'warning' || s === 'caution') return 'warn';
  return 'pass';
}

/**
 * Produces the complete 7-stage Fail-Closed Safety Gate breakdown for an item.
 * Reads real `item.safety.stages` from backend when present; otherwise derives an accurate
 * 1-to-1 stage breakdown from `item.safety.reasons` and `item.safety.status`.
 */
export function deriveSafetyStages(item) {
  const safety = item?.safety || { status: 'allow', reasons: [] };
  const reasons = Array.isArray(safety.reasons) ? safety.reasons : [];
  const reasonByCode = new Map();
  for (const r of reasons) {
    if (r?.code) reasonByCode.set(String(r.code).toLowerCase(), r);
  }

  // Prefer backend-provided stages if available
  const backendStages = Array.isArray(safety.stages) ? safety.stages : null;
  if (backendStages && backendStages.length > 0) {
    const byNum = new Map(backendStages.map((st) => [Number(st.stage), st]));
    return SAFETY_STAGES_META.map((meta) => {
      const hit = byNum.get(meta.stage) || backendStages.find((st) => st.key === meta.key);
      if (!hit) {
        return {
          ...meta,
          status: 'pass',
          matchedReasons: []
        };
      }
      const codes = Array.isArray(hit.reasonCodes)
        ? hit.reasonCodes
        : Array.isArray(hit.reason_codes)
        ? hit.reason_codes
        : [];
      const matchedReasons = codes.map((code) => {
        const lower = String(code || '').toLowerCase();
        return reasonByCode.get(lower) || { code: lower, message: code, detail: null };
      });
      return {
        ...meta,
        status: normalizeStageStatus(hit.status),
        matchedReasons
      };
    });
  }

  // Deterministic frontend derivation from item.safety.reasons
  const overallStatus = String(safety.status || 'allow').toLowerCase();
  const strat = normalizeStrategy(item?.strategy);
  const unassigned = [];

  const buckets = new Map(SAFETY_STAGES_META.map((m) => [m.stage, []]));
  for (const r of reasons) {
    const code = String(r?.code || '').toLowerCase();
    const owner = SAFETY_STAGES_META.find((m) => m.codes.has(code));
    if (owner) {
      buckets.get(owner.stage).push(r);
    } else {
      unassigned.push(r);
    }
  }
  if (unassigned.length > 0) {
    buckets.get(7).push(...unassigned);
  }

  return SAFETY_STAGES_META.map((meta) => {
    const matched = buckets.get(meta.stage) || [];
    let status = 'pass';
    if (matched.length > 0) {
      if (overallStatus === 'block') {
        const allWarnOnly = matched.every((r) => WARN_ONLY_CODES.has(String(r.code || '').toLowerCase()));
        status = allWarnOnly ? 'warn' : 'block';
      } else if (overallStatus === 'warn') {
        status = 'warn';
      } else {
        status = 'warn';
      }
    } else if (
      meta.stage === 7 &&
      (strat.kind === 'advisoryOnly' || strat.kind === 'vacuumOffline') &&
      matched.length === 0
    ) {
      status = 'warn';
    }
    return {
      ...meta,
      status,
      matchedReasons: matched
    };
  });
}

function riskShortLabel(riskTier) {
  if (riskTier === 'safeRebuildable') return t('risk.t1Short');
  if (riskTier === 'cautionHistory') return t('risk.t2Short');
  return t('risk.t3Short');
}

function renderChildrenTreeSection(inspector, item) {
  if (inspector.loading) {
    return `
      <div class="inspector-skeleton-list" aria-busy="true">
        <div class="skeleton-row"></div>
        <div class="skeleton-row"></div>
        <div class="skeleton-row"></div>
        <div class="skeleton-row"></div>
      </div>
      <p class="inspector-children-hint">${escapeHtml(t('inspector.childrenLoading'))}</p>
    `;
  }

  if (inspector.error) {
    return `
      <div class="banner banner-warn banner-compact">
        <p class="banner-text">${escapeHtml(t('inspector.childrenError', { error: inspector.error }))}</p>
      </div>
    `;
  }

  const data = inspector.children;
  const rows = data?.children || [];
  if (!data || rows.length === 0) {
    return `<p class="inspector-children-hint">${escapeHtml(t('inspector.childrenEmpty'))}</p>`;
  }

  const denom = Math.max(
    1,
    data.totalPhysicalBytes || item.size?.physicalBytes || rows[0]?.physicalBytes || 1
  );

  const childRowsHtml = rows
    .map((child) => {
      const pct = Math.min(100, Math.max(2, Math.round((child.physicalBytes / denom) * 100)));
      const displayPct = Math.max(1, Math.round((child.physicalBytes / denom) * 100));
      return `
        <div class="child-tree-row cat-${escapeHtml(item.category)}">
          <span class="child-tree-icon" aria-hidden="true">
            ${renderIcon(child.isDir ? 'folder' : 'file', '', 14)}
          </span>
          <div class="child-tree-main">
            <div class="child-tree-top">
              <span class="child-tree-name mono" title="${escapeHtml(child.path || child.name)}">${escapeHtml(child.name)}</span>
              ${
                child.isDir && child.fileCount > 1
                  ? `<span class="child-tree-count tabular">${escapeHtml(t('list.filesUnit', { count: formatCount(child.fileCount) }))}</span>`
                  : ''
              }
            </div>
            <div class="child-tree-bar" aria-hidden="true">
              <div class="child-tree-bar-fill" style="width:${pct}%"></div>
            </div>
          </div>
          <div class="child-tree-size mono tabular">
            <span>${escapeHtml(formatBytes(child.physicalBytes, 1))}</span>
            <span class="child-tree-pct">${displayPct}%</span>
          </div>
        </div>
      `;
    })
    .join('');

  const otherRowHtml =
    data.truncated && data.otherCount > 0
      ? `
        <div class="child-tree-row child-tree-other">
          <span class="child-tree-icon" aria-hidden="true">${renderIcon('layers', '', 13)}</span>
          <div class="child-tree-main">
            <span class="child-tree-name">${escapeHtml(t('inspector.childrenOther', { count: formatCount(data.otherCount) }))}</span>
          </div>
          <div class="child-tree-size mono tabular">
            <span>${escapeHtml(formatBytes(data.otherBytes || 0, 1))}</span>
          </div>
        </div>
      `
      : '';

  return `<div class="child-tree-list">${childRowsHtml}${otherRowHtml}</div>`;
}

function renderStrategySection(item) {
  const strat = normalizeStrategy(item.strategy);

  if (strat.kind === 'delegateCli') {
    const cmd = strat.previewCmd || [strat.program, ...(strat.args || [])].join(' ');
    return `
      <div class="cli-preview-box">
        <div class="inspector-strat-head">
          <span class="chip chip-info">${escapeHtml(t('strategy.delegateCli'))}</span>
        </div>
        <div class="cli-cmd-line">
          <code>$ ${escapeHtml(cmd)}</code>
          <button type="button" class="btn btn-ghost btn-xs" data-inspector-copy-cmd="${escapeHtml(cmd)}">
            ${renderIcon('copy', '', 12)}
            <span>${escapeHtml(t('preview.copyCmd'))}</span>
          </button>
        </div>
      </div>
    `;
  }

  if (strat.kind === 'vacuumOffline' || strat.kind === 'advisoryOnly') {
    const guide = getGuidance(strat.guidanceKey);
    return `
      <div class="banner banner-info banner-compact">
        <div class="banner-body">
          <span class="banner-icon" aria-hidden="true">${renderIcon(strat.kind === 'vacuumOffline' ? 'database' : 'hardDrive', '', 16)}</span>
          <div>
            <p class="banner-title">${escapeHtml(guide.title || t(`strategy.${strat.kind}`))}</p>
            <p class="banner-text">${escapeHtml(guide.steps)}</p>
          </div>
        </div>
      </div>
    `;
  }

  return `
    <div class="inspector-trash-card">
      <span class="inspector-trash-icon" aria-hidden="true">${renderIcon('trash', '', 15)}</span>
      <div class="inspector-trash-copy">
        <span class="inspector-trash-title">${escapeHtml(t('strategy.trash'))}</span>
        <span class="inspector-trash-desc">${escapeHtml(t('inspector.strategyTrashDesc'))}</span>
      </div>
    </div>
  `;
}

export function renderInspectorDrawer(callbacks) {
  const backdrop = document.getElementById('drawer-backdrop');
  const drawerEl = document.getElementById('inspector-drawer');
  const contentEl = document.getElementById('inspector-drawer-content');
  if (!backdrop || !drawerEl || !contentEl) return;

  const state = getState();
  const { inspector, drawer, scanReport, selectedIds, config } = state;

  if (!inspector?.open || !inspector.itemId) {
    drawerEl.classList.add('hidden');
    if (!drawer?.open) {
      backdrop.classList.add('hidden');
    }
    return;
  }

  const item = (scanReport?.items || []).find((i) => i.id === inspector.itemId);
  if (!item) {
    drawerEl.classList.add('hidden');
    if (!drawer?.open) {
      backdrop.classList.add('hidden');
    }
    return;
  }

  backdrop.classList.remove('hidden');
  drawerEl.classList.remove('hidden');

  const size = item.size || {};
  const blocked = isItemBlocked(item);
  const selected = selectedIds.has(item.id);
  const status = item.safety?.status || 'allow';
  const isSparse = (size.logicalBytes || 0) > (size.physicalBytes || 0) * 1.05;
  const canReveal = Boolean(item.path && !item.path.startsWith('docker://'));
  const isWhitelisted = new Set(config?.whitelistPaths || []).has(item.path);

  const stages = deriveSafetyStages(item);
  const stagesHtml = stages
    .map((st) => {
      const iconName =
        st.status === 'block' ? 'xCircle' : st.status === 'warn' ? 'alertTriangle' : 'checkCircle';
      const statusLabel =
        st.status === 'block'
          ? t('inspector.stageBlock')
          : st.status === 'warn'
          ? t('inspector.stageWarn')
          : t('inspector.stagePass');

      const detailHtml =
        st.matchedReasons.length > 0
          ? st.matchedReasons
              .map((r) => {
                const loc = formatSafetyReason(r);
                return `
                  <div class="stage-reason-line">
                    <span class="stage-reason-msg">${escapeHtml(loc.message)}</span>
                    ${loc.detail ? `<span class="stage-reason-detail mono">${escapeHtml(loc.detail)}</span>` : ''}
                  </div>
                `;
              })
              .join('')
          : `<span class="stage-desc">${escapeHtml(t(st.descKey))}</span>`;

      return `
        <div class="safety-stage-row stage-${escapeHtml(st.status)}">
          <div class="stage-badge-col">
            <span class="stage-num tabular">${st.stage}</span>
            <span class="stage-status-icon" aria-hidden="true">${renderIcon(iconName, '', 14)}</span>
          </div>
          <div class="stage-body-col">
            <div class="stage-name-line">
              <span class="stage-name">${escapeHtml(t(st.nameKey))}</span>
              <span class="stage-pill stage-pill-${escapeHtml(st.status)}">${escapeHtml(statusLabel)}</span>
            </div>
            ${detailHtml}
          </div>
        </div>
      `;
    })
    .join('');

  contentEl.innerHTML = `
    <div class="drawer-header inspector-header">
      <div class="inspector-header-main">
        ${getItemToolIcon(item, 'tool-badge-lg')}
        <div class="inspector-header-copy">
          <h2 id="inspector-title" class="drawer-title inspector-title">${escapeHtml(item.name)}</h2>
          <div class="inspector-header-pills">
            <span class="cat-pill cat-${escapeHtml(item.category)}">
              <span class="cat-dot"></span>
              <span class="cat-pill-label">${escapeHtml(t(`categories.${item.category}`))}</span>
            </span>
            <span class="chip risk-${escapeHtml(item.riskTier)}">${escapeHtml(riskShortLabel(item.riskTier))}</span>
            <span class="safety-chip safety-chip-static safety-${escapeHtml(status)}">${escapeHtml(t(`safety.${status}`))}</span>
          </div>
        </div>
      </div>
      <button type="button" class="icon-btn" data-inspector-action="close" aria-label="${escapeHtml(t('preview.close'))}">
        ${renderIcon('x', '', 15)}
      </button>
    </div>

    <div class="drawer-body inspector-body">
      <!-- Full Path & Metadata Bar -->
      <div class="inspector-path-box">
        <div class="inspector-path-row">
          <code class="inspector-path-text mono" title="${escapeHtml(item.path)}">${escapeHtml(item.path)}</code>
          <button type="button" class="btn btn-ghost btn-xs" data-inspector-copy-path="${escapeHtml(item.path)}">
            ${renderIcon('copy', '', 12)}
            <span>${escapeHtml(t('inspector.copyPath'))}</span>
          </button>
        </div>
        <div class="inspector-meta-strip">
          <span>${escapeHtml(t('inspector.ruleIdLabel'))}: <code class="mono">${escapeHtml(item.ruleId || '—')}</code></span>
          <span title="${escapeHtml(formatDateTime(item.lastModifiedMs))}">
            ${escapeHtml(t('inspector.modifiedLabel'))}: <strong>${escapeHtml(formatRelativeTime(item.lastModifiedMs))}</strong>
          </span>
        </div>
      </div>

      <!-- Honest Storage Breakdown -->
      <section class="inspector-section">
        <div class="inspector-section-head">
          <h3 class="plan-section-title">${escapeHtml(t('inspector.storageTitle'))}</h3>
          <div class="inspector-section-chips">
            <span class="chip chip-neutral tabular">${escapeHtml(t('list.filesUnit', { count: formatCount(size.fileCount || 0) }))}</span>
            ${size.cowEstimated ? `<span class="chip chip-cow">APFS CoW</span>` : ''}
            ${isSparse ? `<span class="chip chip-info">${escapeHtml(t('treemap.tooltipSparse'))}</span>` : ''}
          </div>
        </div>
        <div class="inspector-storage-grid">
          <div class="inspector-kpi">
            <span class="inspector-kpi-label">${escapeHtml(t('inspector.reclaimableNow'))}</span>
            <span class="inspector-kpi-val mono tabular ${(size.reclaimableNowBytes || 0) > 0 ? 'is-emerald' : ''}">${escapeHtml(formatBytes(size.reclaimableNowBytes || 0, 2))}</span>
          </div>
          <div class="inspector-kpi">
            <span class="inspector-kpi-label">${escapeHtml(t('inspector.physicalOnDisk'))}</span>
            <span class="inspector-kpi-val mono tabular">${escapeHtml(formatBytes(size.physicalBytes || 0, 2))}</span>
          </div>
          <div class="inspector-kpi">
            <span class="inspector-kpi-label">${escapeHtml(t('inspector.sharedHardlink'))}</span>
            <span class="inspector-kpi-val mono tabular">${escapeHtml(formatBytes(size.sharedHardlinkBytes || 0, 1))}</span>
          </div>
          <div class="inspector-kpi">
            <span class="inspector-kpi-label">${escapeHtml(t('inspector.logicalApparent'))}</span>
            <span class="inspector-kpi-val mono tabular">${escapeHtml(formatBytes(size.logicalBytes || 0, 2))}</span>
          </div>
        </div>
      </section>

      <!-- Visual 7-Stage Fail-Closed Safety Gate Checklist -->
      <section class="inspector-section">
        <div class="inspector-section-head">
          <h3 class="plan-section-title">${escapeHtml(t('inspector.safetyTitle'))}</h3>
        </div>
        <div class="safety-stages-list">
          ${stagesHtml}
        </div>
      </section>

      <!-- Top Largest Sub-Files & Subdirectories -->
      <section class="inspector-section">
        <div class="inspector-section-head">
          <h3 class="plan-section-title">${escapeHtml(t('inspector.childrenTitle'))}</h3>
        </div>
        ${renderChildrenTreeSection(inspector, item)}
      </section>

      <!-- Cleanup Strategy / CLI / Compaction Guidance -->
      <section class="inspector-section">
        <div class="inspector-section-head">
          <h3 class="plan-section-title">${escapeHtml(t('inspector.strategyTitle'))}</h3>
        </div>
        ${renderStrategySection(item)}
      </section>
    </div>

    <div class="drawer-footer inspector-footer">
      <div class="inspector-footer-left">
        <button
          type="button"
          class="btn btn-secondary btn-sm"
          data-inspector-action="reveal"
          ${canReveal ? '' : 'disabled'}
        >
          ${renderIcon('folderOpen', '', 13)}
          <span>${escapeHtml(t('list.reveal'))}</span>
        </button>
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          data-inspector-action="whitelist"
          ${isWhitelisted || !canReveal ? 'disabled' : ''}
        >
          ${renderIcon('shieldCheck', '', 13)}
          <span>${escapeHtml(isWhitelisted ? t('inspector.whitelistedAlready') : t('list.whitelist'))}</span>
        </button>
      </div>

      <button
        type="button"
        class="btn ${selected ? 'btn-secondary' : 'btn-primary'} btn-sm"
        data-inspector-action="toggle-select"
        ${blocked ? 'disabled' : ''}
        title="${blocked ? escapeHtml(t('safety.blockedHint')) : ''}"
      >
        ${renderIcon(selected ? 'checkCircle' : 'check', '', 14)}
        <span>${escapeHtml(selected ? t('inspector.deselectForCleanup') : t('inspector.selectForCleanup'))}</span>
      </button>
    </div>
  `;

  contentEl.onclick = async (e) => {
    const copyPathBtn = e.target.closest('[data-inspector-copy-path]');
    if (copyPathBtn) {
      const pathVal = copyPathBtn.getAttribute('data-inspector-copy-path');
      try {
        await navigator.clipboard.writeText(pathVal);
        callbacks.showToast(t('inspector.pathCopiedToast'), 'info');
      } catch {
        callbacks.showToast(pathVal, 'info');
      }
      return;
    }

    const copyCmdBtn = e.target.closest('[data-inspector-copy-cmd]');
    if (copyCmdBtn) {
      const cmd = copyCmdBtn.getAttribute('data-inspector-copy-cmd');
      try {
        await navigator.clipboard.writeText(cmd);
        callbacks.showToast(t('preview.copiedToast'), 'info');
      } catch {
        callbacks.showToast(cmd, 'info');
      }
      return;
    }

    const actBtn = e.target.closest('[data-inspector-action]');
    if (!actBtn) return;
    const act = actBtn.getAttribute('data-inspector-action');
    if (act === 'close') {
      callbacks.closeInspector();
    } else if (act === 'reveal') {
      callbacks.revealPath(item.path);
    } else if (act === 'whitelist') {
      callbacks.addWhitelist(item.path);
    } else if (act === 'toggle-select') {
      toggleItemSelection(item.id);
    }
  };
}
