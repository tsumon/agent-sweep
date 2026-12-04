// Tauri v2 IPC bridge with automatic offline Mock Mode fallback for browser preview.
import { CATEGORY_ORDER } from './state.js';
import { normalizeStrategy } from './format.js';

const GB = 1024 * 1024 * 1024;
const MB = 1024 * 1024;
const DAY_MS = 24 * 60 * 60 * 1000;

export function isTauriRuntime() {
  return Boolean(
    typeof window !== 'undefined' &&
      window.__TAURI__ &&
      window.__TAURI__.core &&
      typeof window.__TAURI__.core.invoke === 'function'
  );
}

function normalizeScanEvent(evt) {
  if (!evt || typeof evt !== 'object') return { event: 'unknown' };
  const kind = evt.event || 'unknown';
  if (kind === 'started') {
    return { event: 'started', scanId: evt.scanId || evt.scan_id || '' };
  }
  if (kind === 'progress') {
    return {
      event: 'progress',
      scannedEntries: evt.scannedEntries ?? evt.scanned_entries ?? 0,
      foundItems: evt.foundItems ?? evt.found_items ?? 0,
      currentPath: evt.currentPath ?? evt.current_path ?? ''
    };
  }
  if (kind === 'itemFound') {
    return { event: 'itemFound', item: evt.item };
  }
  if (kind === 'permissionSkipped') {
    return { event: 'permissionSkipped', path: evt.path || '' };
  }
  if (kind === 'completed') {
    return { event: 'completed', report: evt.report };
  }
  return { event: kind };
}

async function tauriInvoke(cmd, args = {}) {
  return window.__TAURI__.core.invoke(cmd, args);
}

// ============================================================================
// REALISTIC IN-MEMORY MOCK BACKEND (Active ONLY when window.__TAURI__ is absent)
// ============================================================================
let mockCancelled = false;
let mockConfig = {
  scanRoots: ['/Users/dev/Projects', '/Users/dev/Developer'],
  activeDaysThreshold: 7,
  whitelistPaths: ['/Users/dev/Projects/production-core'],
  whitelistGlobs: ['**/important-checkpoints/**', '**/*.keep'],
  enabledCategories: [...CATEGORY_ORDER],
  language: 'auto',
  theme: 'system'
};

const now = Date.now();

function buildInitialMockItems() {
  return [
    // --- Category 1: agentData ---
    {
      id: 'item-ag-recordings',
      ruleId: 'antigravity.browser_recordings',
      name: 'Antigravity Browser Recordings',
      category: 'agentData',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/.gemini/antigravity/browser_recordings',
      displayPath: '~/.gemini/antigravity/browser_recordings',
      projectRoot: null,
      tags: ['antigravity', 'media'],
      size: {
        physicalBytes: Math.round(4.62 * GB),
        logicalBytes: Math.round(4.62 * GB),
        reclaimableNowBytes: Math.round(4.62 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 3842
      },
      lastModifiedMs: now - 16 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-ag-scratch',
      ruleId: 'antigravity.brain_scratch_logs',
      name: 'Antigravity Brain Scratch & Logs',
      category: 'agentData',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/.gemini/antigravity/brain/9a4f2c/scratch',
      displayPath: '~/.gemini/antigravity/brain/9a4f2c/scratch',
      projectRoot: null,
      tags: ['antigravity', 'logs'],
      size: {
        physicalBytes: Math.round(1.18 * GB),
        logicalBytes: Math.round(1.18 * GB),
        reclaimableNowBytes: Math.round(1.18 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 1290
      },
      lastModifiedMs: now - 19 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-claude-history',
      ruleId: 'claude_code.file_history',
      name: 'Claude Code File History Snapshots',
      category: 'agentData',
      riskTier: 'cautionHistory',
      path: '/Users/dev/.claude/file-history',
      displayPath: '~/.claude/file-history',
      projectRoot: null,
      tags: ['claude', 'history'],
      size: {
        physicalBytes: Math.round(2.34 * GB),
        logicalBytes: Math.round(2.34 * GB),
        reclaimableNowBytes: Math.round(2.34 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 8410
      },
      lastModifiedMs: now - 14 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: {
        status: 'warn',
        reasons: [
          {
            code: 'caution_history',
            message: 'Contains per-edit rewind backups',
            detail: null
          }
        ]
      },
      selectedByDefault: false
    },
    {
      id: 'item-cursor-cache',
      ruleId: 'cursor.cached_data',
      name: 'Cursor CachedData & GPUCache',
      category: 'agentData',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Library/Application Support/Cursor/CachedData',
      displayPath: '~/Library/Application Support/Cursor/CachedData',
      projectRoot: null,
      tags: ['cursor', 'cache'],
      size: {
        physicalBytes: Math.round(1.45 * GB),
        logicalBytes: Math.round(1.45 * GB),
        reclaimableNowBytes: Math.round(1.45 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 5120
      },
      lastModifiedMs: now - 11 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-cursor-vscdb',
      ruleId: 'cursor.state_vscdb_bloat',
      name: 'Cursor state.vscdb (SQLite Bloat)',
      category: 'agentData',
      riskTier: 'highRiskExternal',
      path: '/Users/dev/Library/Application Support/Cursor/User/globalStorage/state.vscdb',
      displayPath: '~/Library/Application Support/Cursor/User/globalStorage/state.vscdb',
      projectRoot: null,
      tags: ['cursor', 'sqlite'],
      size: {
        physicalBytes: Math.round(3.12 * GB),
        logicalBytes: Math.round(3.12 * GB),
        reclaimableNowBytes: 0,
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 1
      },
      lastModifiedMs: now - 10 * DAY_MS,
      strategy: { kind: 'vacuumOffline', guidanceKey: 'cursor_state_vscdb_vacuum' },
      safety: {
        status: 'warn',
        reasons: [
          {
            code: 'active_sqlite_wal',
            message: 'SQLite WAL Active — Never Raw-Delete',
            detail: 'state.vscdb-wal'
          }
        ]
      },
      selectedByDefault: false
    },
    {
      id: 'item-ag-active',
      ruleId: 'antigravity.active_brain',
      name: 'Antigravity Active Session Brain',
      category: 'agentData',
      riskTier: 'cautionHistory',
      path: '/Users/dev/.gemini/antigravity/brain/5e0b0536',
      displayPath: '~/.gemini/antigravity/brain/5e0b0536',
      projectRoot: null,
      tags: ['antigravity'],
      size: {
        physicalBytes: Math.round(640 * MB),
        logicalBytes: Math.round(640 * MB),
        reclaimableNowBytes: 0,
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 418
      },
      lastModifiedMs: now - 2 * 60 * 60 * 1000,
      strategy: { kind: 'trash' },
      safety: {
        status: 'block',
        reasons: [
          {
            code: 'live_agent_session',
            message: 'Active 2 hours ago (within active-days threshold)',
            detail: null
          },
          {
            code: 'active_process',
            message: 'Owning process Antigravity is currently running',
            detail: 'Antigravity (PID 48219)'
          }
        ]
      },
      selectedByDefault: false
    },

    // --- Category 2: projectBuilds ---
    {
      id: 'item-rust-target',
      ruleId: 'project.rust_target',
      name: 'Rust Debug Target (agent-engine)',
      category: 'projectBuilds',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Projects/agent-engine/target',
      displayPath: '~/Projects/agent-engine/target',
      projectRoot: '/Users/dev/Projects/agent-engine',
      tags: ['rust', 'build'],
      size: {
        physicalBytes: Math.round(6.48 * GB),
        logicalBytes: Math.round(6.48 * GB),
        reclaimableNowBytes: Math.round(6.48 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 18420
      },
      lastModifiedMs: now - 22 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-node-modules',
      ruleId: 'project.node_modules',
      name: 'node_modules (saas-dashboard)',
      category: 'projectBuilds',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Projects/saas-dashboard/node_modules',
      displayPath: '~/Projects/saas-dashboard/node_modules',
      projectRoot: '/Users/dev/Projects/saas-dashboard',
      tags: ['node', 'pnpm'],
      size: {
        physicalBytes: Math.round(2.85 * GB),
        logicalBytes: Math.round(2.85 * GB),
        reclaimableNowBytes: Math.round(1.92 * GB),
        sharedHardlinkBytes: Math.round(930 * MB),
        cowEstimated: true,
        fileCount: 94210
      },
      lastModifiedMs: now - 18 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-py-venv',
      ruleId: 'project.python_venv',
      name: 'Python .venv (ml-eval)',
      category: 'projectBuilds',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Projects/ml-eval/.venv',
      displayPath: '~/Projects/ml-eval/.venv',
      projectRoot: '/Users/dev/Projects/ml-eval',
      tags: ['python', 'venv'],
      size: {
        physicalBytes: Math.round(1.94 * GB),
        logicalBytes: Math.round(1.94 * GB),
        reclaimableNowBytes: Math.round(1.94 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 24115
      },
      lastModifiedMs: now - 31 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-wt-clean',
      ruleId: 'project.git_worktree_orphan',
      name: 'Orphaned Git Worktree (legacy-api-fix)',
      category: 'projectBuilds',
      riskTier: 'cautionHistory',
      path: '/Users/dev/Projects/legacy-api-wt-fix',
      displayPath: '~/Projects/legacy-api-wt-fix',
      projectRoot: '/Users/dev/Projects/legacy-api',
      tags: ['git', 'worktree'],
      size: {
        physicalBytes: Math.round(1.32 * GB),
        logicalBytes: Math.round(1.32 * GB),
        reclaimableNowBytes: Math.round(1.32 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 6420
      },
      lastModifiedMs: now - 27 * DAY_MS,
      strategy: {
        kind: 'delegateCli',
        program: 'git',
        args: ['-C', '/Users/dev/Projects/legacy-api', 'worktree', 'remove', '/Users/dev/Projects/legacy-api-wt-fix'],
        previewCmd: 'git -C ~/Projects/legacy-api worktree remove ~/Projects/legacy-api-wt-fix'
      },
      safety: {
        status: 'warn',
        reasons: [
          {
            code: 'worktree_clean_pushed',
            message: 'Clean pushed git worktree (27 days idle)',
            detail: null
          }
        ]
      },
      selectedByDefault: false
    },
    {
      id: 'item-wt-dirty',
      ruleId: 'project.git_worktree_dirty',
      name: 'Agent Sandbox Worktree (live-checkout)',
      category: 'projectBuilds',
      riskTier: 'highRiskExternal',
      path: '/Users/dev/Projects/live-checkout-wt',
      displayPath: '~/Projects/live-checkout-wt',
      projectRoot: '/Users/dev/Projects/live-checkout',
      tags: ['git', 'worktree'],
      size: {
        physicalBytes: Math.round(1.78 * GB),
        logicalBytes: Math.round(1.78 * GB),
        reclaimableNowBytes: 0,
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 7310
      },
      lastModifiedMs: now - 12 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: {
        status: 'block',
        reasons: [
          {
            code: 'git_dirty_worktree',
            message: 'Dirty Git Worktree',
            detail: 'feat/checkout-v2'
          }
        ]
      },
      selectedByDefault: false
    },
    {
      id: 'item-next-recent',
      ruleId: 'project.nextjs_cache',
      name: '.next Build Cache (web-app)',
      category: 'projectBuilds',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Projects/web-app/.next',
      displayPath: '~/Projects/web-app/.next',
      projectRoot: '/Users/dev/Projects/web-app',
      tags: ['nextjs', 'build'],
      size: {
        physicalBytes: Math.round(760 * MB),
        logicalBytes: Math.round(760 * MB),
        reclaimableNowBytes: 0,
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 3190
      },
      lastModifiedMs: now - 2 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: {
        status: 'block',
        reasons: [
          {
            code: 'active_project',
            message: 'Active 2 days ago',
            detail: null
          }
        ]
      },
      selectedByDefault: false
    },

    // --- Category 3: toolCaches ---
    {
      id: 'item-playwright',
      ruleId: 'cache.playwright_browsers',
      name: 'Playwright Chromium & WebKit Binaries',
      category: 'toolCaches',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Library/Caches/ms-playwright',
      displayPath: '~/Library/Caches/ms-playwright',
      projectRoot: null,
      tags: ['browser', 'mcp', 'playwright'],
      size: {
        physicalBytes: Math.round(3.24 * GB),
        logicalBytes: Math.round(3.24 * GB),
        reclaimableNowBytes: Math.round(3.24 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 6840
      },
      lastModifiedMs: now - 24 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-npx-mcp',
      ruleId: 'cache.npm_npx_mcp',
      name: 'npm _npx & Ephemeral MCP Server Caches',
      category: 'toolCaches',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/.npm/_npx',
      displayPath: '~/.npm/_npx',
      projectRoot: null,
      tags: ['mcp', 'npm'],
      size: {
        physicalBytes: Math.round(1.68 * GB),
        logicalBytes: Math.round(1.68 * GB),
        reclaimableNowBytes: Math.round(1.68 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 41200
      },
      lastModifiedMs: now - 15 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-uv-mcp',
      ruleId: 'cache.uv_archive',
      name: 'uv Wheel & MCP uvx Archive Cache',
      category: 'toolCaches',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/.cache/uv/archive-v0',
      displayPath: '~/.cache/uv/archive-v0',
      projectRoot: null,
      tags: ['mcp', 'uv', 'python'],
      size: {
        physicalBytes: Math.round(2.15 * GB),
        logicalBytes: Math.round(2.15 * GB),
        reclaimableNowBytes: Math.round(1.24 * GB),
        sharedHardlinkBytes: Math.round(910 * MB),
        cowEstimated: true,
        fileCount: 31540
      },
      lastModifiedMs: now - 17 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-pnpm-store',
      ruleId: 'cache.pnpm_store',
      name: 'pnpm Global Content-Addressable Store',
      category: 'toolCaches',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/Library/pnpm/store/v3',
      displayPath: '~/Library/pnpm/store/v3',
      projectRoot: null,
      tags: ['pnpm', 'package-cache'],
      size: {
        physicalBytes: Math.round(3.8 * GB),
        logicalBytes: Math.round(3.8 * GB),
        reclaimableNowBytes: Math.round(1.65 * GB),
        sharedHardlinkBytes: Math.round(2.15 * GB),
        cowEstimated: true,
        fileCount: 78400
      },
      lastModifiedMs: now - 13 * DAY_MS,
      strategy: {
        kind: 'delegateCli',
        program: 'pnpm',
        args: ['store', 'prune'],
        previewCmd: 'pnpm store prune'
      },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-cargo-cache',
      ruleId: 'cache.cargo_registry',
      name: 'Cargo Registry & Git Checkouts Cache',
      category: 'toolCaches',
      riskTier: 'safeRebuildable',
      path: '/Users/dev/.cargo/registry/cache',
      displayPath: '~/.cargo/registry/cache',
      projectRoot: null,
      tags: ['rust', 'cargo'],
      size: {
        physicalBytes: Math.round(1.52 * GB),
        logicalBytes: Math.round(1.52 * GB),
        reclaimableNowBytes: Math.round(1.52 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 4820
      },
      lastModifiedMs: now - 20 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },

    // --- Category 4: modelsDocker ---
    {
      id: 'item-docker-buildx',
      ruleId: 'docker.buildx_cache',
      name: 'Docker Buildx / BuildKit Cache',
      category: 'modelsDocker',
      riskTier: 'safeRebuildable',
      path: 'docker://buildx-cache',
      displayPath: 'docker://buildx-cache (Docker Engine)',
      projectRoot: null,
      tags: ['docker', 'buildx'],
      size: {
        physicalBytes: Math.round(7.84 * GB),
        logicalBytes: Math.round(7.84 * GB),
        reclaimableNowBytes: Math.round(7.84 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 142
      },
      lastModifiedMs: now - 9 * DAY_MS,
      strategy: {
        kind: 'delegateCli',
        program: 'docker',
        args: ['builder', 'prune', '-f'],
        previewCmd: 'docker builder prune -f'
      },
      safety: { status: 'allow', reasons: [] },
      selectedByDefault: true
    },
    {
      id: 'item-ollama-qwen',
      ruleId: 'models.ollama_weight',
      name: 'Ollama Model: qwen2.5-coder:14b',
      category: 'modelsDocker',
      riskTier: 'highRiskExternal',
      path: '/Users/dev/.ollama/models/manifests/registry.ollama.ai/library/qwen2.5-coder/14b',
      displayPath: '~/.ollama/models/…/qwen2.5-coder:14b',
      projectRoot: null,
      tags: ['ollama', 'llm'],
      size: {
        physicalBytes: Math.round(8.95 * GB),
        logicalBytes: Math.round(8.95 * GB),
        reclaimableNowBytes: Math.round(8.95 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 5
      },
      lastModifiedMs: now - 35 * DAY_MS,
      strategy: {
        kind: 'delegateCli',
        program: 'ollama',
        args: ['rm', 'qwen2.5-coder:14b'],
        previewCmd: 'ollama rm qwen2.5-coder:14b'
      },
      safety: {
        status: 'warn',
        reasons: [
          {
            code: 'large_llm_weight',
            message: 'Large Local LLM Weight (8.95 GB)',
            detail: 'qwen2.5-coder:14b'
          }
        ]
      },
      selectedByDefault: false
    },
    {
      id: 'item-hf-cache',
      ruleId: 'models.huggingface_repo',
      name: 'HuggingFace Hub: Qwen2.5-7B-Instruct',
      category: 'modelsDocker',
      riskTier: 'highRiskExternal',
      path: '/Users/dev/.cache/huggingface/hub/models--Qwen--Qwen2.5-7B-Instruct',
      displayPath: '~/.cache/huggingface/hub/models--Qwen--Qwen2.5-7B-Instruct',
      projectRoot: null,
      tags: ['huggingface', 'llm'],
      size: {
        physicalBytes: Math.round(6.2 * GB),
        logicalBytes: Math.round(6.2 * GB),
        reclaimableNowBytes: Math.round(6.2 * GB),
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 28
      },
      lastModifiedMs: now - 42 * DAY_MS,
      strategy: { kind: 'trash' },
      safety: {
        status: 'warn',
        reasons: [
          {
            code: 'high_risk_model',
            message: 'Large Local Model Cache',
            detail: null
          }
        ]
      },
      selectedByDefault: false
    },
    {
      id: 'item-docker-raw',
      ruleId: 'docker.vm_disk_macos',
      name: 'Docker Desktop Sparse VM Disk (Docker.raw)',
      category: 'modelsDocker',
      riskTier: 'highRiskExternal',
      path: '/Users/dev/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw',
      displayPath: '~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw',
      projectRoot: null,
      tags: ['docker', 'vm-disk', 'sparse'],
      size: {
        physicalBytes: Math.round(11.4 * GB),
        logicalBytes: Math.round(64.0 * GB),
        reclaimableNowBytes: 0,
        sharedHardlinkBytes: 0,
        cowEstimated: false,
        fileCount: 1
      },
      lastModifiedMs: now - 3 * DAY_MS,
      strategy: { kind: 'advisoryOnly', guidanceKey: 'docker_raw_macos' },
      safety: {
        status: 'warn',
        reasons: [
          {
            code: 'sparse_vm_disk',
            message: 'Sparse APFS VM Disk (64 GB logical / 11.4 GB physical)',
            detail: 'Docker.raw (64.0 GB / 11.4 GB)'
          }
        ]
      },
      selectedByDefault: false
    }
  ];
}

let mockCatalog = buildInitialMockItems();
let mockPlans = new Map();
let mockHistory = [
  {
    runId: 'run-20261201-0942',
    timestamp: new Date(now - 3 * DAY_MS).toISOString(),
    action: 'trash',
    path: '/Users/dev/.gemini/antigravity/browser_recordings/old-session-7f1a',
    ruleId: 'antigravity.browser_recordings',
    freedBytes: Math.round(2.14 * GB),
    status: 'trashed',
    trashedLocation: '/Users/dev/.Trash/old-session-7f1a',
    error: null
  },
  {
    runId: 'run-20261201-0942',
    timestamp: new Date(now - 3 * DAY_MS).toISOString(),
    action: 'delegateCli',
    path: 'docker://buildx-cache',
    ruleId: 'docker.buildx_cache',
    freedBytes: Math.round(4.36 * GB),
    status: 'delegated',
    trashedLocation: null,
    error: null
  }
];

function evaluateMockItemAgainstConfig(item) {
  const clone = JSON.parse(JSON.stringify(item));
  const thresholdMs = mockConfig.activeDaysThreshold * DAY_MS;
  const ageMs = Math.max(0, Date.now() - clone.lastModifiedMs);

  // Whitelist path match
  const matchedWhitelist = (mockConfig.whitelistPaths || []).some(
    (wp) => wp && (clone.path === wp || clone.path.startsWith(wp + '/'))
  );
  if (matchedWhitelist) {
    clone.safety = {
      status: 'block',
      reasons: [
        {
          code: 'whitelisted_path',
          message: 'Protected by user whitelist',
          detail: clone.path
        }
      ]
    };
    clone.size.reclaimableNowBytes = 0;
    clone.selectedByDefault = false;
    return clone;
  }

  // Re-evaluate active days threshold for time-based items
  if (clone.id === 'item-next-recent') {
    if (ageMs < thresholdMs) {
      const days = Math.max(1, Math.round(ageMs / DAY_MS));
      clone.safety = {
        status: 'block',
        reasons: [
          {
            code: 'active_project',
            message: `Active ${days} days ago`,
            detail: null
          }
        ]
      };
      clone.size.reclaimableNowBytes = 0;
      clone.selectedByDefault = false;
    } else {
      clone.safety = { status: 'allow', reasons: [] };
      clone.size.reclaimableNowBytes = clone.size.physicalBytes;
      clone.selectedByDefault = true;
    }
  }
  return clone;
}

function aggregateMockReport(items, startedAtIso, durationMs) {
  const totals = {
    physicalBytes: 0,
    logicalBytes: 0,
    reclaimableNowBytes: 0,
    sharedHardlinkBytes: 0,
    cowEstimated: false,
    fileCount: 0
  };
  const catMap = new Map(
    CATEGORY_ORDER.map((c) => [
      c,
      {
        category: c,
        itemCount: 0,
        physicalBytes: 0,
        reclaimableNowBytes: 0,
        sharedHardlinkBytes: 0
      }
    ])
  );

  for (const item of items) {
    totals.physicalBytes += item.size.physicalBytes;
    totals.logicalBytes += item.size.logicalBytes;
    totals.reclaimableNowBytes += item.size.reclaimableNowBytes;
    totals.sharedHardlinkBytes += item.size.sharedHardlinkBytes;
    totals.fileCount += item.size.fileCount;
    if (item.size.cowEstimated) totals.cowEstimated = true;

    const cs = catMap.get(item.category);
    if (cs) {
      cs.itemCount += 1;
      cs.physicalBytes += item.size.physicalBytes;
      cs.reclaimableNowBytes += item.size.reclaimableNowBytes;
      cs.sharedHardlinkBytes += item.size.sharedHardlinkBytes;
    }
  }

  return {
    scanId: `scan-${Date.now().toString(36)}`,
    startedAt: startedAtIso,
    completedAt: new Date().toISOString(),
    durationMs,
    totals,
    categories: CATEGORY_ORDER.map((c) => catMap.get(c)),
    items,
    skippedPermissions: [
      '/Users/dev/Library/Mail',
      '/Users/dev/Library/Safari',
      '/Users/dev/Library/Containers/com.apple.Home'
    ],
    warnings: []
  };
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function mockSha256Hex(text) {
  try {
    if (window.crypto && window.crypto.subtle) {
      const buf = new TextEncoder().encode(text);
      const digest = await window.crypto.subtle.digest('SHA-256', buf);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
  } catch {
    // Fallback below
  }
  let hash = 2166136261;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(16, '0').repeat(4);
}

// ============================================================================
// PUBLIC IPC API (Matches Tauri v2 Backend Contract 100%)
// ============================================================================

export async function startScan({ options = null, onEvent = null } = {}) {
  if (isTauriRuntime()) {
    const channel = new window.__TAURI__.core.Channel();
    channel.onmessage = (evt) => {
      if (typeof onEvent === 'function') {
        onEvent(normalizeScanEvent(evt));
      }
    };
    return tauriInvoke('start_scan', { options, onEvent: channel });
  }

  // Mock streaming scan
  mockCancelled = false;
  const startedAt = new Date().toISOString();
  const t0 = performance.now();
  const scanId = `scan-${Date.now().toString(36)}`;
  const enabled = new Set(options?.categories || mockConfig.enabledCategories || CATEGORY_ORDER);
  const candidates = mockCatalog
    .filter((i) => enabled.has(i.category))
    .map(evaluateMockItemAgainstConfig);

  onEvent?.({ event: 'started', scanId });

  let walked = 0;
  const found = [];
  for (let i = 0; i < candidates.length; i += 1) {
    if (mockCancelled) {
      onEvent?.({ event: 'cancelled' });
      throw new Error('Scan cancelled');
    }
    const item = candidates[i];
    walked += Math.max(120, Math.round(item.size.fileCount * 0.45));
    found.push(item);
    onEvent?.({
      event: 'progress',
      scannedEntries: walked,
      foundItems: found.length,
      currentPath: item.displayPath
    });
    onEvent?.({ event: 'itemFound', item });
    if (i === 4) {
      onEvent?.({ event: 'permissionSkipped', path: '/Users/dev/Library/Mail' });
    }
    await delay(42);
  }

  const report = aggregateMockReport(found, startedAt, Math.round(performance.now() - t0));
  onEvent?.({ event: 'completed', report });
  return report;
}

export async function cancelScan() {
  if (isTauriRuntime()) {
    return tauriInvoke('cancel_scan');
  }
  mockCancelled = true;
  return true;
}

export async function buildPlan({ itemIds, mode = 'trash' }) {
  if (isTauriRuntime()) {
    return tauriInvoke('build_plan', { itemIds, mode });
  }
  await delay(140);
  const idSet = new Set(itemIds);
  const selected = mockCatalog
    .filter((i) => idSet.has(i.id))
    .map(evaluateMockItemAgainstConfig);

  const planItems = selected.map((item) => ({
    itemId: item.id,
    canonicalPath: item.path,
    ruleId: item.ruleId,
    name: item.name,
    category: item.category,
    riskTier: item.riskTier,
    mode,
    strategy: item.strategy,
    size: item.size,
    expectedFileId: [16777234, 980000 + Math.floor(Math.random() * 50000)],
    expectedMtimeMs: item.lastModifiedMs,
    safety: item.safety
  }));

  let totalReclaimableBytes = 0;
  let totalSharedBytes = 0;
  let blockedCount = 0;
  let warningCount = 0;

  for (const pi of planItems) {
    if (pi.safety.status === 'block') {
      blockedCount += 1;
    } else {
      totalReclaimableBytes += pi.size.reclaimableNowBytes;
      totalSharedBytes += pi.size.sharedHardlinkBytes;
      if (pi.safety.status === 'warn') warningCount += 1;
    }
  }

  const planId = `plan-${Date.now().toString(36)}`;
  const payload = JSON.stringify({ planId, mode, ids: itemIds });
  const planSha256 = await mockSha256Hex(payload);
  const manifest = {
    planId,
    createdAt: new Date().toISOString(),
    appVersion: '0.1.0-demo',
    configHash: (await mockSha256Hex(JSON.stringify(mockConfig))).slice(0, 16),
    planSha256,
    mode,
    items: planItems,
    totalReclaimableBytes,
    totalSharedBytes,
    blockedCount,
    warningCount
  };
  mockPlans.set(planId, manifest);
  return manifest;
}

export async function executePlan({ planId, confirmPermanent = false }) {
  if (isTauriRuntime()) {
    return tauriInvoke('execute_plan', { planId, confirmPermanent });
  }
  await delay(420);
  const plan = mockPlans.get(planId);
  if (!plan) throw new Error('Plan expired or not found');
  if (plan.mode === 'permanent' && !confirmPermanent) {
    throw new Error('Permanent deletion requires explicit confirmation');
  }

  const runId = `run-${Date.now().toString(36)}`;
  const completedAt = new Date().toISOString();
  const results = [];
  let freedBytes = 0;
  let succeededCount = 0;
  let skippedCount = 0;
  let failedCount = 0;
  const removedIds = new Set();

  for (const pi of plan.items) {
    const strat = normalizeStrategy(pi.strategy);
    if (pi.safety.status === 'block') {
      skippedCount += 1;
      results.push({
        itemId: pi.itemId,
        path: pi.canonicalPath,
        status: 'skipped',
        freedBytes: 0,
        error: 'Blocked by safety gate',
        cliOutput: null
      });
      continue;
    }
    if (strat.kind === 'advisoryOnly' || strat.kind === 'vacuumOffline') {
      skippedCount += 1;
      results.push({
        itemId: pi.itemId,
        path: pi.canonicalPath,
        status: 'skipped',
        freedBytes: 0,
        error: 'Advisory/manual compaction only',
        cliOutput: null
      });
      continue;
    }

    const freed = pi.size.reclaimableNowBytes;
    freedBytes += freed;
    succeededCount += 1;
    removedIds.add(pi.itemId);

    let status = plan.mode === 'permanent' ? 'deleted' : 'trashed';
    let action = plan.mode === 'permanent' ? 'permanent' : 'trash';
    let cliOutput = null;
    let trashedLocation = null;

    if (strat.kind === 'delegateCli') {
      status = 'delegated';
      action = 'delegateCli';
      cliOutput = `$ ${strat.previewCmd}\nReclaimed space cleanly (exit code 0).`;
    } else if (status === 'trashed') {
      const leaf = pi.canonicalPath.split(/[\\/]/).pop() || pi.itemId;
      trashedLocation = `/Users/dev/.Trash/${leaf}`;
    }

    results.push({
      itemId: pi.itemId,
      path: pi.canonicalPath,
      status,
      freedBytes: freed,
      error: null,
      cliOutput
    });

    mockHistory.unshift({
      runId,
      timestamp: completedAt,
      action,
      path: pi.canonicalPath,
      ruleId: pi.ruleId,
      freedBytes: freed,
      status,
      trashedLocation,
      error: null,
      _mockItemBackup: mockCatalog.find((m) => m.id === pi.itemId) || null
    });
  }

  mockCatalog = mockCatalog.filter((m) => !removedIds.has(m.id));

  return {
    runId,
    planId,
    completedAt,
    freedBytes,
    succeededCount,
    skippedCount,
    failedCount,
    results
  };
}

export async function getConfig() {
  if (isTauriRuntime()) {
    return tauriInvoke('get_config');
  }
  return JSON.parse(JSON.stringify(mockConfig));
}

export async function saveConfig({ config }) {
  if (isTauriRuntime()) {
    return tauriInvoke('save_config', { config });
  }
  mockConfig = JSON.parse(JSON.stringify(config));
  return JSON.parse(JSON.stringify(mockConfig));
}

export async function addWhitelistPath({ path }) {
  if (isTauriRuntime()) {
    return tauriInvoke('add_whitelist_path', { path });
  }
  if (path && !mockConfig.whitelistPaths.includes(path)) {
    mockConfig.whitelistPaths.push(path);
  }
  return JSON.parse(JSON.stringify(mockConfig));
}

export async function pickDirectory() {
  if (isTauriRuntime()) {
    return tauriInvoke('pick_directory');
  }
  // Friendly browser fallback
  const demoFolders = [
    '/Users/dev/Workspaces',
    '/Users/dev/Code/ai-experiments',
    '/Users/dev/Repos'
  ];
  const candidate = demoFolders.find((p) => !mockConfig.scanRoots.includes(p)) || '/Users/dev/Code';
  return candidate;
}

export async function revealInOs({ path }) {
  if (isTauriRuntime()) {
    return tauriInvoke('reveal_in_os', { path });
  }
  console.info('[AgentSweep Mock] reveal_in_os:', path);
}

export async function getHistory({ limit = 200 } = {}) {
  if (isTauriRuntime()) {
    return tauriInvoke('get_history', { limit });
  }
  return mockHistory.slice(0, limit).map(({ _mockItemBackup, ...entry }) => entry);
}

export async function undoRun({ runId }) {
  if (isTauriRuntime()) {
    return tauriInvoke('undo_run', { runId });
  }
  await delay(260);
  let restoredCount = 0;
  let failedCount = 0;
  const messages = [];

  for (const entry of mockHistory) {
    if (entry.runId !== runId) continue;
    if (entry.status === 'trashed') {
      entry.status = 'restored';
      restoredCount += 1;
      if (entry._mockItemBackup && !mockCatalog.some((m) => m.id === entry._mockItemBackup.id)) {
        mockCatalog.push(entry._mockItemBackup);
      }
      messages.push(`Restored ${entry.path} from Trash`);
    } else if (entry.status === 'delegated') {
      messages.push(`CLI action (${entry.ruleId}) cannot be undone automatically`);
    }
  }

  return { restoredCount, failedCount, messages };
}

export async function runDoctor() {
  if (isTauriRuntime()) {
    return tauriInvoke('run_doctor');
  }
  return {
    os: 'macos',
    arch: 'aarch64',
    hasFullDiskAccess: false,
    availableTools: [
      { name: 'git', available: true, version: '2.47.1' },
      { name: 'docker', available: true, version: '27.3.1' },
      { name: 'ollama', available: true, version: '0.5.7' },
      { name: 'pnpm', available: true, version: '9.15.0' },
      { name: 'uv', available: true, version: '0.5.14' },
      { name: 'sqlite3', available: true, version: '3.43.2' },
      { name: 'brew', available: true, version: '4.4.12' }
    ],
    diskVolumes: [
      {
        name: 'Macintosh HD',
        mountPoint: '/',
        totalBytes: 1000 * GB,
        availableBytes: 186 * GB
      }
    ],
    notices: [
      {
        code: 'macos_fda_missing',
        severity: 'warn',
        title: 'Full Disk Access not granted',
        detail: 'Some TCC-protected directories under ~/Library were skipped; core AI agent caches remain accessible.'
      },
      {
        code: 'apfs_cow_awareness',
        severity: 'info',
        title: 'APFS Clone & Sparse File Detection Active',
        detail: 'Physical block usage (st_blocks * 512) and hardlink inode deduplication are enabled.'
      }
    ]
  };
}

export async function openMacosFdaSettings() {
  if (isTauriRuntime()) {
    return tauriInvoke('open_macos_fda_settings');
  }
  console.info('[AgentSweep Mock] open_macos_fda_settings');
}

export async function onTrayQuickScan(handler) {
  if (
    typeof window !== 'undefined' &&
    window.__TAURI__ &&
    window.__TAURI__.event &&
    typeof window.__TAURI__.event.listen === 'function'
  ) {
    return window.__TAURI__.event.listen('tray-quick-scan', (event) => {
      if (typeof handler === 'function') {
        handler(event);
      }
    });
  }
  // Safe no-op unlisten handle in browser Mock Mode
  return () => {};
}
