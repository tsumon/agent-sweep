// Reactive pub/sub application store for AgentSweep.
import { normalizeStrategy } from './format.js';

export const CATEGORY_ORDER = [
  'agentData',
  'projectBuilds',
  'toolCaches',
  'modelsDocker'
];

export const RISK_ORDER = {
  safeRebuildable: 1,
  cautionHistory: 2,
  highRiskExternal: 3
};

const initialState = {
  activeView: 'overview',
  isMockMode: false,
  scanStatus: 'idle', // 'idle' | 'scanning' | 'ready'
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
  },
  scanReport: null,
  selectedIds: new Set(),
  filters: {
    category: 'all',
    riskTier: 'all',
    mcpOnly: false,
    hideBlocked: false,
    query: '',
    sortBy: 'reclaimable', // 'reclaimable' | 'physical' | 'mtime' | 'name' | 'risk'
    sortDir: 'desc' // 'desc' | 'asc'
  },
  treemap: {
    drillCategory: null,
    metric: 'reclaimable', // 'reclaimable' | 'physical'
    vizMode: 'treemap' // 'treemap' | 'sunburst'
  },
  list: {
    groupBy: 'flat', // 'flat' | 'category' | 'project'
    collapsedGroups: new Set(),
    focusedItemId: null
  },
  inspector: {
    open: false,
    itemId: null,
    loading: false,
    children: null,
    error: null
  },
  drawer: {
    open: false,
    mode: 'trash', // 'trash' | 'permanent'
    loading: false,
    executing: false,
    plan: null,
    executionReport: null,
    error: null,
    permanentChecked: false,
    permanentPhrase: ''
  },
  config: {
    scanRoots: [],
    activeDaysThreshold: 7,
    whitelistPaths: [],
    whitelistGlobs: [],
    enabledCategories: [...CATEGORY_ORDER],
    language: 'auto',
    theme: 'system'
  },
  doctor: null,
  history: [],
  savingsStats: null,
  presets: [],
  expandedAdvisory: null,
  resolvedTheme: 'dark',
  resolvedLang: 'en',
  dismissedBanners: new Set()
};

let state = initialState;
const listeners = new Set();

export function getState() {
  return state;
}

export function setState(patch, reason = 'update') {
  const next = typeof patch === 'function' ? patch(state) : { ...state, ...patch };
  state = next;
  for (const listener of listeners) {
    try {
      listener(state, reason);
    } catch (err) {
      console.error('[AgentSweep store listener error]', err);
    }
  }
}

export function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function isItemBlocked(item) {
  return item?.safety?.status === 'block';
}

export function isItemSafeT1(item) {
  if (!item) return false;
  const strat = normalizeStrategy(item.strategy);
  return (
    item.riskTier === 'safeRebuildable' &&
    item.safety?.status === 'allow' &&
    strat.kind !== 'advisoryOnly' &&
    strat.kind !== 'vacuumOffline'
  );
}

export function computeSelectionMetrics(report = state.scanReport, selectedIds = state.selectedIds) {
  const result = {
    count: 0,
    reclaimableBytes: 0,
    physicalBytes: 0,
    sharedBytes: 0,
    cliCount: 0,
    advisoryCount: 0,
    warnCount: 0
  };
  if (!report || !Array.isArray(report.items) || !selectedIds || selectedIds.size === 0) {
    return result;
  }
  for (const item of report.items) {
    if (!selectedIds.has(item.id)) continue;
    result.count += 1;
    result.reclaimableBytes += item.size?.reclaimableNowBytes || 0;
    result.physicalBytes += item.size?.physicalBytes || 0;
    result.sharedBytes += item.size?.sharedHardlinkBytes || 0;
    const strat = normalizeStrategy(item.strategy);
    if (strat.kind === 'delegateCli') result.cliCount += 1;
    if (strat.kind === 'advisoryOnly' || strat.kind === 'vacuumOffline') result.advisoryCount += 1;
    if (item.safety?.status === 'warn') result.warnCount += 1;
  }
  return result;
}

export function toggleItemSelection(itemId) {
  const report = state.scanReport;
  if (!report) return false;
  const item = report.items.find((i) => i.id === itemId);
  if (!item || isItemBlocked(item)) return false;

  const next = new Set(state.selectedIds);
  if (next.has(itemId)) {
    next.delete(itemId);
  } else {
    next.add(itemId);
  }
  setState({ selectedIds: next }, 'selection');
  return true;
}

export function selectSafeT1Items(categoryFilter = null) {
  const report = state.scanReport;
  if (!report) return { count: 0, bytes: 0 };
  const next = new Set(state.selectedIds);
  let addedCount = 0;
  let totalBytes = 0;

  for (const item of report.items) {
    if (categoryFilter && item.category !== categoryFilter) continue;
    if (isItemSafeT1(item)) {
      next.add(item.id);
      addedCount += 1;
      totalBytes += item.size?.reclaimableNowBytes || 0;
    }
  }
  setState({ selectedIds: next }, 'selection');
  return { count: addedCount, bytes: totalBytes };
}

export function clearSelection() {
  setState({ selectedIds: new Set() }, 'selection');
}

export function setSelectedIds(itemIds) {
  const report = state.scanReport;
  if (!report || !Array.isArray(report.items)) {
    setState({ selectedIds: new Set() }, 'selection');
    return 0;
  }
  const wanted = new Set(itemIds || []);
  const next = new Set();
  for (const item of report.items) {
    if (wanted.has(item.id) && !isItemBlocked(item)) {
      next.add(item.id);
    }
  }
  setState({ selectedIds: next }, 'selection');
  return next.size;
}

export function setFilters(partial) {
  setState(
    {
      filters: {
        ...state.filters,
        ...partial
      }
    },
    'filters'
  );
}

export function getFilteredItems(report = state.scanReport, filters = state.filters) {
  if (!report || !Array.isArray(report.items)) return [];
  const q = (filters.query || '').trim().toLowerCase();

  const filtered = report.items.filter((item) => {
    if (filters.category !== 'all' && item.category !== filters.category) return false;
    if (filters.riskTier !== 'all' && item.riskTier !== filters.riskTier) return false;
    if (filters.mcpOnly && !(Array.isArray(item.tags) && item.tags.includes('mcp'))) return false;
    if (filters.hideBlocked && isItemBlocked(item)) return false;

    if (q) {
      const reasonsText = (item.safety?.reasons || [])
        .map((r) => `${r.code || ''} ${r.message || ''} ${r.detail || ''}`)
        .join(' ');
      const haystack = [
        item.name,
        item.ruleId,
        item.displayPath,
        item.path,
        ...(item.tags || []),
        reasonsText
      ]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });

  const dir = filters.sortDir === 'asc' ? 1 : -1;
  filtered.sort((a, b) => {
    let cmp = 0;
    switch (filters.sortBy) {
      case 'physical':
        cmp = (a.size?.physicalBytes || 0) - (b.size?.physicalBytes || 0);
        break;
      case 'mtime':
        cmp = (a.lastModifiedMs || 0) - (b.lastModifiedMs || 0);
        break;
      case 'name':
        cmp = String(a.name || '').localeCompare(String(b.name || ''));
        break;
      case 'risk':
        cmp = (RISK_ORDER[a.riskTier] || 9) - (RISK_ORDER[b.riskTier] || 9);
        break;
      case 'reclaimable':
      default:
        cmp = (a.size?.reclaimableNowBytes || 0) - (b.size?.reclaimableNowBytes || 0);
        if (cmp === 0) {
          cmp = (a.size?.physicalBytes || 0) - (b.size?.physicalBytes || 0);
        }
        break;
    }
    return cmp * dir;
  });

  return filtered;
}
