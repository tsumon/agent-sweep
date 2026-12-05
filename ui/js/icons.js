// AgentSweep Geometric SVG Icon System & AI Agent / Dev Tool Badges
// Zero external dependencies, zero emojis, strict CSP compliant, no duplicate SVG IDs.
import { escapeHtml } from './format.js';

const SVG_BASE =
  'viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';

/**
 * Core geometric UI icon library (16px default, scalable cleanly via CSS or size arg).
 */
export const ICONS = {
  // Brand emblem (standalone geometric mark for sidebar)
  brand: `<svg viewBox="0 0 28 28" width="24" height="24" fill="none" aria-hidden="true">
    <rect x="1.5" y="1.5" width="25" height="25" rx="7.5" fill="currentColor" fill-opacity="0.14" stroke="currentColor" stroke-opacity="0.35" stroke-width="1.2" />
    <path d="M8.5 19.5L13.2 8.2L19.6 13.1L15 19.5H8.5Z" fill="#ffffff" fill-opacity="0.94" />
    <path d="M16.5 7.2L18.1 8.8M20.2 10.2L21.4 11.6M14.3 6.2L14.9 7.8" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round" />
  </svg>`,

  // Sidebar navigation
  overview: `<svg ${SVG_BASE}>
    <rect x="2.75" y="2.75" width="6" height="6" rx="1.6" />
    <rect x="11.25" y="2.75" width="6" height="6" rx="1.6" />
    <rect x="2.75" y="11.25" width="6" height="6" rx="1.6" />
    <rect x="11.25" y="11.25" width="6" height="6" rx="1.6" />
  </svg>`,

  treemap: `<svg ${SVG_BASE}>
    <rect x="2.5" y="3" width="15" height="14" rx="2" />
    <line x1="10" y1="3" x2="10" y2="17" />
    <line x1="10" y1="10.2" x2="17.5" y2="10.2" />
    <line x1="2.5" y1="12.2" x2="10" y2="12.2" />
  </svg>`,

  sunburst: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="3.2" />
    <circle cx="10" cy="10" r="7.2" />
    <line x1="10" y1="2.8" x2="10" y2="6.8" />
    <line x1="16.2" y1="13.6" x2="12.8" y2="11.6" />
    <line x1="3.8" y1="13.6" x2="7.2" y2="11.6" />
  </svg>`,

  list: `<svg ${SVG_BASE}>
    <line x1="7.5" y1="5.5" x2="17" y2="5.5" />
    <line x1="7.5" y1="10" x2="17" y2="10" />
    <line x1="7.5" y1="14.5" x2="17" y2="14.5" />
    <circle cx="4" cy="5.5" r="1.05" fill="currentColor" stroke="none" />
    <circle cx="4" cy="10" r="1.05" fill="currentColor" stroke="none" />
    <circle cx="4" cy="14.5" r="1.05" fill="currentColor" stroke="none" />
  </svg>`,

  history: `<svg ${SVG_BASE}>
    <path d="M3.5 10a6.5 6.5 0 1 0 1.9-4.6L3.5 7.3" />
    <polyline points="3.5 3.5 3.5 7.3 7.3 7.3" />
    <polyline points="10 6.6 10 10.2 12.6 11.8" />
  </svg>`,

  settings: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="2.75" />
    <path d="M10 2.75v1.7M10 15.55v1.7M2.75 10h1.7M15.55 10h1.7M4.87 4.87l1.2 1.2M13.93 13.93l1.2 1.2M15.13 4.87l-1.2 1.2M6.07 13.93l-1.2 1.2" />
  </svg>`,

  // Topbar & primary actions
  scan: `<svg ${SVG_BASE}>
    <circle cx="9.2" cy="9.2" r="5.6" />
    <line x1="13.4" y1="13.4" x2="17.2" y2="17.2" />
    <path d="M9.2 6.4v2.8l2 1.1" />
  </svg>`,

  rescan: `<svg ${SVG_BASE}>
    <path d="M16.5 10a6.5 6.5 0 1 1-1.6-4.25L16.8 7.5" />
    <polyline points="16.8 3.6 16.8 7.5 12.9 7.5" />
  </svg>`,

  stop: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <rect x="7.3" y="7.3" width="5.4" height="5.4" rx="1" fill="currentColor" stroke="none" />
  </svg>`,

  radar: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" stroke-opacity="0.45" />
    <circle cx="10" cy="10" r="4.1" stroke-opacity="0.7" />
    <path d="M10 10L15 5" />
    <circle cx="10" cy="10" r="1.4" fill="currentColor" stroke="none" />
  </svg>`,

  search: `<svg ${SVG_BASE}>
    <circle cx="8.8" cy="8.8" r="5.5" />
    <line x1="13" y1="13" x2="17" y2="17" />
  </svg>`,

  command: `<svg ${SVG_BASE}>
    <path d="M13.5 6.5a2 2 0 1 0-2-2v11a2 2 0 1 0 2-2h-7a2 2 0 1 0 2 2v-11a2 2 0 1 0-2 2h7z" />
  </svg>`,

  sun: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="3.4" />
    <path d="M10 2.5v1.8M10 15.7v1.8M2.5 10h1.8M15.7 10h1.8M4.7 4.7l1.25 1.25M14.05 14.05l1.25 1.25M15.3 4.7l-1.25 1.25M5.95 14.05l-1.25 1.25" />
  </svg>`,

  moon: `<svg ${SVG_BASE}>
    <path d="M16.2 12.4A6.5 6.5 0 0 1 7.6 3.8a6.8 6.8 0 1 0 8.6 8.6z" />
  </svg>`,

  monitor: `<svg ${SVG_BASE}>
    <rect x="2.5" y="3.5" width="15" height="10.5" rx="1.8" />
    <line x1="7" y1="17" x2="13" y2="17" />
    <line x1="10" y1="14" x2="10" y2="17" />
  </svg>`,

  globe: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <ellipse cx="10" cy="10" rx="3.2" ry="7.2" />
    <line x1="2.8" y1="10" x2="17.2" y2="10" />
  </svg>`,

  sparkles: `<svg ${SVG_BASE}>
    <path d="M10 2.5l1.7 4.3 4.3 1.7-4.3 1.7L10 14.5l-1.7-4.3L4 8.5l4.3-1.7L10 2.5z" />
    <path d="M15.6 13.6l.7 1.7 1.7.7-1.7.7-.7 1.7-.7-1.7-1.7-.7 1.7-.7.7-1.7z" stroke-width="1.3" />
  </svg>`,

  // Safety stages & verdicts
  shield: `<svg ${SVG_BASE}>
    <path d="M10 2.5L3.8 5.2v4.5c0 3.9 2.6 6.9 6.2 7.8 3.6-.9 6.2-3.9 6.2-7.8V5.2L10 2.5z" />
  </svg>`,

  shieldCheck: `<svg ${SVG_BASE}>
    <path d="M10 2.5L3.8 5.2v4.5c0 3.9 2.6 6.9 6.2 7.8 3.6-.9 6.2-3.9 6.2-7.8V5.2L10 2.5z" />
    <polyline points="7.2 10.2 9.2 12.2 13 8.2" />
  </svg>`,

  shieldAlert: `<svg ${SVG_BASE}>
    <path d="M10 2.5L3.8 5.2v4.5c0 3.9 2.6 6.9 6.2 7.8 3.6-.9 6.2-3.9 6.2-7.8V5.2L10 2.5z" />
    <line x1="10" y1="7.2" x2="10" y2="10.8" />
    <circle cx="10" cy="13.2" r="0.85" fill="currentColor" stroke="none" />
  </svg>`,

  shieldX: `<svg ${SVG_BASE}>
    <path d="M10 2.5L3.8 5.2v4.5c0 3.9 2.6 6.9 6.2 7.8 3.6-.9 6.2-3.9 6.2-7.8V5.2L10 2.5z" />
    <line x1="7.8" y1="8" x2="12.2" y2="12.4" />
    <line x1="12.2" y1="8" x2="7.8" y2="12.4" />
  </svg>`,

  allow: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <polyline points="6.8 10.2 9 12.4 13.4 7.8" />
  </svg>`,

  warn: `<svg ${SVG_BASE}>
    <path d="M10 3.1L2.6 16h14.8L10 3.1z" />
    <line x1="10" y1="8" x2="10" y2="11.6" />
    <circle cx="10" cy="13.9" r="0.85" fill="currentColor" stroke="none" />
  </svg>`,

  block: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <line x1="5.2" y1="14.8" x2="14.8" y2="5.2" />
  </svg>`,

  lock: `<svg ${SVG_BASE}>
    <rect x="4.2" y="9" width="11.6" height="8" rx="2" />
    <path d="M6.8 9V6.5a3.2 3.2 0 0 1 6.4 0V9" />
  </svg>`,

  unlock: `<svg ${SVG_BASE}>
    <rect x="4.2" y="9" width="11.6" height="8" rx="2" />
    <path d="M6.8 9V6.5a3.2 3.2 0 0 1 6.1-1.2" />
  </svg>`,

  // Status & feedback
  check: `<svg ${SVG_BASE}>
    <polyline points="4.5 10.5 8.2 14.2 15.8 6.4" />
  </svg>`,

  checkCircle: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <polyline points="6.8 10.2 9 12.4 13.4 7.8" />
  </svg>`,

  alertTriangle: `<svg ${SVG_BASE}>
    <path d="M10 3.1L2.6 16h14.8L10 3.1z" />
    <line x1="10" y1="8" x2="10" y2="11.6" />
    <circle cx="10" cy="13.9" r="0.85" fill="currentColor" stroke="none" />
  </svg>`,

  info: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <line x1="10" y1="9" x2="10" y2="13.8" />
    <circle cx="10" cy="6.4" r="0.85" fill="currentColor" stroke="none" />
  </svg>`,

  x: `<svg ${SVG_BASE}>
    <line x1="5.2" y1="5.2" x2="14.8" y2="14.8" />
    <line x1="14.8" y1="5.2" x2="5.2" y2="14.8" />
  </svg>`,

  xCircle: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <line x1="7.4" y1="7.4" x2="12.6" y2="12.6" />
    <line x1="12.6" y1="7.4" x2="7.4" y2="12.6" />
  </svg>`,

  // Actions & metadata
  folder: `<svg ${SVG_BASE}>
    <path d="M2.8 5.2a1.5 1.5 0 0 1 1.5-1.5h3.5l1.5 1.8h6.4a1.5 1.5 0 0 1 1.5 1.5v7.8a1.5 1.5 0 0 1-1.5 1.5H4.3a1.5 1.5 0 0 1-1.5-1.5V5.2z" />
  </svg>`,

  folderOpen: `<svg ${SVG_BASE}>
    <path d="M2.8 5.5a1.4 1.4 0 0 1 1.4-1.4h3.4l1.4 1.7h6.2a1.4 1.4 0 0 1 1.4 1.4v1.3H5.2L3.2 15.8V5.5z" />
    <path d="M3.2 15.8l1.8-7.3h12.2l-1.8 7.3H3.2z" />
  </svg>`,

  file: `<svg ${SVG_BASE}>
    <path d="M5 2.8h6.5L15.5 6.8v10.4H5V2.8z" />
    <polyline points="11.5 2.8 11.5 6.8 15.5 6.8" />
  </svg>`,

  terminal: `<svg ${SVG_BASE}>
    <rect x="2.5" y="3.5" width="15" height="13" rx="2" />
    <polyline points="6 8 8.8 10.2 6 12.4" />
    <line x1="10.8" y1="12.5" x2="14.2" y2="12.5" />
  </svg>`,

  database: `<svg ${SVG_BASE}>
    <ellipse cx="10" cy="5.2" rx="6" ry="2.4" />
    <path d="M4 5.2v9.6c0 1.33 2.69 2.4 6 2.4s6-1.07 6-2.4V5.2" />
    <path d="M4 10c0 1.33 2.69 2.4 6 2.4s6-1.07 6-2.4" />
  </svg>`,

  hardDrive: `<svg ${SVG_BASE}>
    <rect x="2.8" y="10.5" width="14.4" height="6" rx="1.6" />
    <path d="M4.6 10.5l2.1-5.8A1.4 1.4 0 0 1 8 3.8h4a1.4 1.4 0 0 1 1.3.9l2.1 5.8" />
    <circle cx="13.8" cy="13.5" r="0.9" fill="currentColor" stroke="none" />
  </svg>`,

  trash: `<svg ${SVG_BASE}>
    <polyline points="3.5 5.5 16.5 5.5" />
    <path d="M7.5 5.5V3.8a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v1.7" />
    <path d="M5.2 5.5l.8 10.7a1.5 1.5 0 0 0 1.5 1.3h5a1.5 1.5 0 0 0 1.5-1.3l.8-10.7" />
    <line x1="8.4" y1="9" x2="8.4" y2="14" />
    <line x1="11.6" y1="9" x2="11.6" y2="14" />
  </svg>`,

  undo: `<svg ${SVG_BASE}>
    <polyline points="6.2 6.8 3 10 6.2 13.2" />
    <path d="M3 10h8.5a4.2 4.2 0 1 1 0 8.4H9" />
  </svg>`,

  copy: `<svg ${SVG_BASE}>
    <rect x="7" y="7" width="9.5" height="9.5" rx="1.6" />
    <path d="M4.8 13H4.3a1.5 1.5 0 0 1-1.5-1.5V4.3a1.5 1.5 0 0 1 1.5-1.5h7.2A1.5 1.5 0 0 1 13 4.3v.5" />
  </svg>`,

  externalLink: `<svg ${SVG_BASE}>
    <path d="M11.5 3.5h5v5" />
    <line x1="9.5" y1="10.5" x2="16.5" y2="3.5" />
    <path d="M15 11.5v3.7a1.3 1.3 0 0 1-1.3 1.3H4.8a1.3 1.3 0 0 1-1.3-1.3V6.3A1.3 1.3 0 0 1 4.8 5h3.7" />
  </svg>`,

  chevronRight: `<svg ${SVG_BASE}>
    <polyline points="7.5 4.5 13 10 7.5 15.5" />
  </svg>`,

  chevronDown: `<svg ${SVG_BASE}>
    <polyline points="4.5 7.5 10 13 15.5 7.5" />
  </svg>`,

  arrowUp: `<svg ${SVG_BASE}>
    <line x1="10" y1="15.5" x2="10" y2="4.5" />
    <polyline points="5.8 8.7 10 4.5 14.2 8.7" />
  </svg>`,

  arrowDown: `<svg ${SVG_BASE}>
    <line x1="10" y1="4.5" x2="10" y2="15.5" />
    <polyline points="5.8 11.3 10 15.5 14.2 11.3" />
  </svg>`,

  sliders: `<svg ${SVG_BASE}>
    <line x1="3.5" y1="5.5" x2="16.5" y2="5.5" />
    <line x1="3.5" y1="10" x2="16.5" y2="10" />
    <line x1="3.5" y1="14.5" x2="16.5" y2="14.5" />
    <circle cx="7" cy="5.5" r="1.7" fill="var(--bg-surface-solid, #111521)" />
    <circle cx="13" cy="10" r="1.7" fill="var(--bg-surface-solid, #111521)" />
    <circle cx="8.5" cy="14.5" r="1.7" fill="var(--bg-surface-solid, #111521)" />
  </svg>`,

  filter: `<svg ${SVG_BASE}>
    <polygon points="3 4 17 4 11.6 10.4 11.6 15.8 8.4 14.4 8.4 10.4 3 4" />
  </svg>`,

  layers: `<svg ${SVG_BASE}>
    <polygon points="10 3 17 6.6 10 10.2 3 6.6 10 3" />
    <polyline points="3 10.4 10 14 17 10.4" />
    <polyline points="3 14.2 10 17.6 17 14.2" />
  </svg>`,

  clock: `<svg ${SVG_BASE}>
    <circle cx="10" cy="10" r="7.2" />
    <polyline points="10 5.8 10 10.2 13.1 11.8" />
  </svg>`,

  zap: `<svg ${SVG_BASE}>
    <polygon points="11.2 2.4 4.5 11 9.8 11 8.8 17.6 15.5 9 10.2 9 11.2 2.4" />
  </svg>`,

  activity: `<svg ${SVG_BASE}>
    <polyline points="2.5 10.5 6 10.5 8.2 4.8 11.8 15.2 14 10.5 17.5 10.5" />
  </svg>`,

  eye: `<svg ${SVG_BASE}>
    <path d="M2.2 10s2.9-5.2 7.8-5.2S17.8 10 17.8 10s-2.9 5.2-7.8 5.2S2.2 10 2.2 10z" />
    <circle cx="10" cy="10" r="2.2" />
  </svg>`,

  gitBranch: `<svg ${SVG_BASE}>
    <circle cx="6" cy="5" r="1.8" />
    <circle cx="14" cy="6.5" r="1.8" />
    <circle cx="6" cy="15" r="1.8" />
    <line x1="6" y1="6.8" x2="6" y2="13.2" />
    <path d="M14 8.3c0 3.2-3.2 4.5-8 4.9" />
  </svg>`,

  package: `<svg ${SVG_BASE}>
    <polygon points="10 2.6 16.8 6.2 16.8 13.8 10 17.4 3.2 13.8 3.2 6.2 10 2.6" />
    <polyline points="3.2 6.2 10 9.8 16.8 6.2" />
    <line x1="10" y1="9.8" x2="10" y2="17.4" />
  </svg>`,

  cpu: `<svg ${SVG_BASE}>
    <rect x="5.5" y="5.5" width="9" height="9" rx="1.6" />
    <rect x="8.2" y="8.2" width="3.6" height="3.6" rx="0.6" />
    <path d="M8 2.6v2.9M12 2.6v2.9M8 14.5v2.9M12 14.5v2.9M2.6 8h2.9M2.6 12h2.9M14.5 8h2.9M14.5 12h2.9" />
  </svg>`,

  box: `<svg ${SVG_BASE}>
    <rect x="3" y="4" width="14" height="4" rx="1.2" />
    <rect x="3" y="10" width="14" height="6.5" rx="1.2" />
    <line x1="7.2" y1="13.2" x2="10.8" y2="13.2" />
  </svg>`,

  refresh: `<svg ${SVG_BASE}>
    <path d="M16.2 7.5A6.5 6.5 0 0 0 4.5 6.8" />
    <polyline points="3.8 3.8 4.3 7.2 7.7 6.8" />
    <path d="M3.8 12.5a6.5 6.5 0 0 0 11.7.7" />
    <polyline points="16.2 16.2 15.7 12.8 12.3 13.2" />
  </svg>`,

  // 4 Canonical Categories
  catAgentData: `<svg ${SVG_BASE}>
    <path d="M10 2.8a4.4 4.4 0 0 1 4.4 4.4v.9a3.4 3.4 0 0 1 2.1 3.1 3.3 3.3 0 0 1-3.3 3.3H6.8a3.3 3.3 0 0 1-3.3-3.3 3.4 3.4 0 0 1 2.1-3.1v-.9A4.4 4.4 0 0 1 10 2.8z" />
    <circle cx="8" cy="10.4" r="1" fill="currentColor" stroke="none" />
    <circle cx="12" cy="10.4" r="1" fill="currentColor" stroke="none" />
    <path d="M8 17.2h4" />
  </svg>`,

  catProjectBuilds: `<svg ${SVG_BASE}>
    <polygon points="10 3 17 6.5 10 10 3 6.5 10 3" />
    <polyline points="3 10.5 10 14 17 10.5" />
    <polyline points="3 14.5 10 18 17 14.5" />
  </svg>`,

  catToolCaches: `<svg ${SVG_BASE}>
    <rect x="3" y="3.8" width="14" height="4.4" rx="1.4" />
    <rect x="3" y="10.2" width="14" height="6.2" rx="1.4" />
    <line x1="6.8" y1="13.3" x2="10.4" y2="13.3" />
    <circle cx="14" cy="6" r="0.8" fill="currentColor" stroke="none" />
  </svg>`,

  catModelsDocker: `<svg ${SVG_BASE}>
    <rect x="3.2" y="7" width="3.8" height="3.3" rx="0.6" />
    <rect x="8.1" y="7" width="3.8" height="3.3" rx="0.6" />
    <rect x="8.1" y="2.8" width="3.8" height="3.3" rx="0.6" />
    <path d="M2.5 11.4h15c-.45 3.4-2.9 5.6-7.3 5.6-4.3 0-7.2-2.1-7.7-5.6z" />
  </svg>`
};

/**
 * Renders an icon from ICONS with merged className and optional explicit pixel size.
 */
export function renderIcon(name, className = '', size = null) {
  const raw = ICONS[name] || ICONS.box;
  const safeCls = className ? `as-icon ${escapeHtml(className)}` : 'as-icon';
  let svg = raw.replace('<svg ', `<svg class="${safeCls}" `);
  if (size !== null && Number.isFinite(Number(size))) {
    const px = String(Math.round(Number(size)));
    svg = svg.replace(/width="\d+"/, `width="${px}"`).replace(/height="\d+"/, `height="${px}"`);
  }
  return svg;
}

/**
 * Returns the geometric SVG icon for one of the 4 canonical AgentSweep categories.
 */
export function getCategoryIcon(category, className = '', size = null) {
  const map = {
    agentData: 'catAgentData',
    projectBuilds: 'catProjectBuilds',
    toolCaches: 'catToolCaches',
    modelsDocker: 'catModelsDocker'
  };
  return renderIcon(map[category] || 'box', className, size);
}

// ============================================================================
// CUSTOM AI AGENT & DEV TOOL BADGE SYSTEM (21 Geometric Vector Emblems)
// ============================================================================
const TOOL_SVG =
  'viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';

export const TOOL_BADGES = {
  antigravity: {
    id: 'antigravity',
    label: 'Antigravity',
    color: '#818cf8',
    svg: `<svg ${TOOL_SVG}>
      <path d="M10 3.2L15.4 15.8L10 12.6L4.6 15.8L10 3.2Z" fill="currentColor" fill-opacity="0.16" />
      <ellipse cx="10" cy="11.2" rx="7.2" ry="2.6" transform="rotate(-18 10 11.2)" />
    </svg>`
  },
  claude: {
    id: 'claude',
    label: 'Claude Code',
    color: '#e07a5f',
    svg: `<svg ${TOOL_SVG}>
      <path d="M10 2.6v14.8M2.6 10h14.8M4.8 4.8l10.4 10.4M15.2 4.8L4.8 15.2" />
      <circle cx="10" cy="10" r="2.1" fill="currentColor" stroke="none" />
    </svg>`
  },
  cursor: {
    id: 'cursor',
    label: 'Cursor',
    color: '#38bdf8',
    svg: `<svg ${TOOL_SVG}>
      <polygon points="10 2.6 16.8 6.4 16.8 13.6 10 17.4 3.2 13.6 3.2 6.4" fill="currentColor" fill-opacity="0.12" />
      <polygon points="7.4 6.2 14.5 9.8 10.2 10.9 8.7 14.6" fill="currentColor" stroke="none" />
    </svg>`
  },
  windsurf: {
    id: 'windsurf',
    label: 'Windsurf',
    color: '#2dd4bf',
    svg: `<svg ${TOOL_SVG}>
      <path d="M3 13.5c2.2-5 5.2-7.5 9-7.5-1.4 2.2-1.8 4.4-1.2 6.8 1.5-2.6 3.5-4.3 6.2-4.8-1.4 3.6-4.2 6-8.2 6.8" fill="currentColor" fill-opacity="0.14" />
      <path d="M3 15.8c3.6 0 7.2-.8 14-2.8" />
    </svg>`
  },
  codex: {
    id: 'codex',
    label: 'Codex',
    color: '#34d399',
    svg: `<svg ${TOOL_SVG}>
      <polygon points="10 2.6 16.6 6.3 16.6 13.7 10 17.4 3.4 13.7 3.4 6.3" fill="currentColor" fill-opacity="0.13" />
      <polyline points="7.5 8.1 9.8 10 7.5 11.9" />
      <line x1="10.8" y1="12" x2="13.2" y2="12" />
    </svg>`
  },
  cline: {
    id: 'cline',
    label: 'Cline / Roo',
    color: '#6366f1',
    svg: `<svg ${TOOL_SVG}>
      <rect x="3" y="5" width="14" height="10.5" rx="3" fill="currentColor" fill-opacity="0.14" />
      <circle cx="7.6" cy="10.2" r="1.2" fill="currentColor" stroke="none" />
      <circle cx="12.4" cy="10.2" r="1.2" fill="currentColor" stroke="none" />
      <line x1="10" y1="2.5" x2="10" y2="5" />
    </svg>`
  },
  vscode: {
    id: 'vscode',
    label: 'VS Code / Editor',
    color: '#3b82f6',
    svg: `<svg ${TOOL_SVG}>
      <path d="M14.5 3.2L17 4.6v10.8l-2.5 1.4-8.8-7.8 8.8-5.8z" fill="currentColor" fill-opacity="0.16" />
      <polyline points="3.4 6.8 6.4 10 3.4 13.2" />
      <line x1="6.4" y1="10" x2="14.5" y2="16.8" />
    </svg>`
  },
  rust: {
    id: 'rust',
    label: 'Rust / Cargo',
    color: '#f97316',
    svg: `<svg ${TOOL_SVG}>
      <circle cx="10" cy="10" r="4.6" fill="currentColor" fill-opacity="0.14" />
      <circle cx="10" cy="10" r="1.6" />
      <path d="M10 2.6v2.2M10 15.2v2.2M2.6 10h2.2M15.2 10h2.2M4.8 4.8l1.6 1.6M13.6 13.6l1.6 1.6M15.2 4.8l-1.6 1.6M6.4 13.6l-1.6 1.6" />
    </svg>`
  },
  node: {
    id: 'node',
    label: 'Node / pnpm / npm',
    color: '#22c55e',
    svg: `<svg ${TOOL_SVG}>
      <polygon points="10 2.6 16.5 6.3 16.5 13.7 10 17.4 3.5 13.7 3.5 6.3" fill="currentColor" fill-opacity="0.14" />
      <path d="M7.6 12.6V7.4l4.8 5.2V7.4" />
    </svg>`
  },
  nextjs: {
    id: 'nextjs',
    label: 'Next.js / Vite',
    color: '#94a3b8',
    svg: `<svg ${TOOL_SVG}>
      <circle cx="10" cy="10" r="7.1" fill="currentColor" fill-opacity="0.12" />
      <path d="M7.2 13.4V6.8l6.8 8.4" />
      <line x1="12.8" y1="6.8" x2="12.8" y2="10.4" />
    </svg>`
  },
  vite: {
    id: 'vite',
    label: 'Vite / Frontend',
    color: '#a855f7',
    svg: `<svg ${TOOL_SVG}>
      <polygon points="3.4 4.2 16.6 4.2 10 17.2 3.4 4.2" fill="currentColor" fill-opacity="0.14" />
      <polyline points="11.2 4.2 8.6 9.8 11.4 9.8 9.2 14.5" />
    </svg>`
  },
  python: {
    id: 'python',
    label: 'Python / uv',
    color: '#38bdf8',
    svg: `<svg ${TOOL_SVG}>
      <path d="M6.8 6.2V4.8A2.2 2.2 0 0 1 9 2.6h2.2a2.2 2.2 0 0 1 2.2 2.2v3a2 2 0 0 1-2 2H8.4a2 2 0 0 0-2 2v1.6" fill="currentColor" fill-opacity="0.14" />
      <path d="M13.2 13.8v1.4a2.2 2.2 0 0 1-2.2 2.2H8.8a2.2 2.2 0 0 1-2.2-2.2v-3a2 2 0 0 1 2-2h3a2 2 0 0 0 2-2V6.6" />
      <circle cx="8.8" cy="5.1" r="0.75" fill="currentColor" stroke="none" />
      <circle cx="11.2" cy="14.9" r="0.75" fill="currentColor" stroke="none" />
    </svg>`
  },
  git: {
    id: 'git',
    label: 'Git Worktree',
    color: '#f43f5e',
    svg: `<svg ${TOOL_SVG}>
      <circle cx="6" cy="5.2" r="1.9" fill="currentColor" fill-opacity="0.18" />
      <circle cx="14.2" cy="6.6" r="1.9" fill="currentColor" fill-opacity="0.18" />
      <circle cx="6" cy="14.8" r="1.9" fill="currentColor" fill-opacity="0.18" />
      <line x1="6" y1="7.1" x2="6" y2="12.9" />
      <path d="M14.2 8.5c0 3.1-3.2 4.2-8.2 4.5" />
    </svg>`
  },
  playwright: {
    id: 'playwright',
    label: 'Playwright / Browser',
    color: '#10b981',
    svg: `<svg ${TOOL_SVG}>
      <rect x="2.8" y="4" width="14.4" height="12" rx="2.2" fill="currentColor" fill-opacity="0.13" />
      <line x1="2.8" y1="7.8" x2="17.2" y2="7.8" />
      <polygon points="8.4 10.2 13 12.4 8.4 14.6" fill="currentColor" stroke="none" />
    </svg>`
  },
  mcp: {
    id: 'mcp',
    label: 'MCP Server',
    color: '#a78bfa',
    svg: `<svg ${TOOL_SVG}>
      <circle cx="5.2" cy="10" r="2.2" fill="currentColor" fill-opacity="0.18" />
      <circle cx="14.8" cy="6" r="2" fill="currentColor" fill-opacity="0.18" />
      <circle cx="14.8" cy="14" r="2" fill="currentColor" fill-opacity="0.18" />
      <line x1="7.3" y1="9.1" x2="12.9" y2="6.8" />
      <line x1="7.3" y1="10.9" x2="12.9" y2="13.2" />
    </svg>`
  },
  docker: {
    id: 'docker',
    label: 'Docker / Container VM',
    color: '#0ea5e9',
    svg: `<svg ${TOOL_SVG}>
      <rect x="3.5" y="7.2" width="3.4" height="3" rx="0.5" fill="currentColor" fill-opacity="0.18" />
      <rect x="7.8" y="7.2" width="3.4" height="3" rx="0.5" fill="currentColor" fill-opacity="0.18" />
      <rect x="7.8" y="3.4" width="3.4" height="3" rx="0.5" fill="currentColor" fill-opacity="0.18" />
      <rect x="12.1" y="7.2" width="3.4" height="3" rx="0.5" fill="currentColor" fill-opacity="0.18" />
      <path d="M2.6 11.4h14.8c-.5 3.3-3 5.5-7.4 5.5-4.3 0-7-2.1-7.4-5.5z" fill="currentColor" fill-opacity="0.12" />
    </svg>`
  },
  ollama: {
    id: 'ollama',
    label: 'Ollama',
    color: '#c084fc',
    svg: `<svg ${TOOL_SVG}>
      <path d="M6.8 8.2V4.2c0-.9 1.5-.9 1.7 0l.5 2.4h2l.5-2.4c.2-.9 1.7-.9 1.7 0v4a4.2 4.2 0 0 1 1.6 3.3c0 2.7-2.1 4.9-4.8 4.9s-4.8-2.2-4.8-4.9a4.2 4.2 0 0 1 1.6-3.3z" fill="currentColor" fill-opacity="0.14" />
      <circle cx="8.3" cy="11.2" r="0.8" fill="currentColor" stroke="none" />
      <circle cx="11.7" cy="11.2" r="0.8" fill="currentColor" stroke="none" />
    </svg>`
  },
  huggingface: {
    id: 'huggingface',
    label: 'HuggingFace / Local LLM',
    color: '#f59e0b',
    svg: `<svg ${TOOL_SVG}>
      <circle cx="10" cy="10" r="6.8" fill="currentColor" fill-opacity="0.14" />
      <circle cx="7.7" cy="8.6" r="0.9" fill="currentColor" stroke="none" />
      <circle cx="12.3" cy="8.6" r="0.9" fill="currentColor" stroke="none" />
      <path d="M7.2 12.2c.8 1.2 1.8 1.8 2.8 1.8s2-.6 2.8-1.8" />
    </svg>`
  },
  sqlite: {
    id: 'sqlite',
    label: 'SQLite Database',
    color: '#06b6d4',
    svg: `<svg ${TOOL_SVG}>
      <ellipse cx="10" cy="5.2" rx="5.8" ry="2.3" fill="currentColor" fill-opacity="0.16" />
      <path d="M4.2 5.2v9.6c0 1.27 2.6 2.3 5.8 2.3s5.8-1.03 5.8-2.3V5.2" />
      <path d="M4.2 10c0 1.27 2.6 2.3 5.8 2.3s5.8-1.03 5.8-2.3" />
    </svg>`
  },
  xcode: {
    id: 'xcode',
    label: 'Xcode / Swift',
    color: '#3b82f6',
    svg: `<svg ${TOOL_SVG}>
      <polygon points="10 3 17 16 3 16" fill="currentColor" fill-opacity="0.14" />
      <line x1="7.5" y1="12.5" x2="12.5" y2="12.5" />
      <line x1="10" y1="7.4" x2="10" y2="12.5" />
    </svg>`
  },
  generic: {
    id: 'generic',
    label: 'Workspace Artifact',
    color: '#94a3b8',
    svg: `<svg ${TOOL_SVG}>
      <polygon points="10 2.8 16.6 6.4 16.6 13.6 10 17.2 3.4 13.6 3.4 6.4" fill="currentColor" fill-opacity="0.12" />
      <polyline points="3.4 6.4 10 10 16.6 6.4" />
      <line x1="10" y1="10" x2="10" y2="17.2" />
    </svg>`
  }
};

/**
 * Resolves the best-matching tool badge ID for any scanned item using ruleId, tags, path, and name.
 */
export function detectItemToolId(item) {
  if (!item || typeof item !== 'object') return 'generic';

  const rule = String(item.ruleId || '').toLowerCase();
  const tags = Array.isArray(item.tags) ? item.tags.map((s) => String(s).toLowerCase()) : [];
  const name = String(item.name || '').toLowerCase();
  const path = String(item.path || item.displayPath || '').toLowerCase();
  const haystack = `${rule} ${tags.join(' ')} ${name} ${path}`;

  // 1. SQLite databases (highlight WAL/VACUUM targets unmistakably)
  if (
    tags.includes('sqlite') ||
    rule.includes('vscdb') ||
    rule.endsWith('.db') ||
    path.endsWith('.vscdb') ||
    path.endsWith('.sqlite') ||
    path.endsWith('.sqlite3') ||
    name.includes('sqlite')
  ) {
    return 'sqlite';
  }

  // 2. Specific AI Coding Agents & Editors
  if (rule.includes('antigravity') || tags.includes('antigravity') || path.includes('.gemini/antigravity')) {
    return 'antigravity';
  }
  if (rule.includes('claude') || tags.includes('claude') || path.includes('/.claude')) {
    return 'claude';
  }
  if (rule.includes('cursor') || tags.includes('cursor')) {
    return 'cursor';
  }
  if (rule.includes('windsurf') || tags.includes('windsurf') || path.includes('codeium')) {
    return 'windsurf';
  }
  if (rule.includes('codex') || tags.includes('codex') || path.includes('/.codex')) {
    return 'codex';
  }
  if (
    rule.includes('cline') ||
    rule.includes('roo') ||
    rule.includes('aider') ||
    rule.includes('goose') ||
    rule.includes('opencode') ||
    tags.includes('cline') ||
    tags.includes('roo') ||
    path.includes('claude-dev')
  ) {
    return 'cline';
  }
  if (rule.includes('vscode') || rule.includes('copilot') || rule.includes('zed') || tags.includes('vscode')) {
    return 'vscode';
  }

  // 3. Browsers / Automation
  if (
    rule.includes('playwright') ||
    rule.includes('puppeteer') ||
    rule.includes('selenium') ||
    rule.includes('cypress') ||
    tags.includes('playwright') ||
    tags.includes('browser')
  ) {
    return 'playwright';
  }

  // 4. Local Models & Containers
  if (rule.includes('ollama') || tags.includes('ollama') || path.includes('.ollama')) {
    return 'ollama';
  }
  if (
    rule.includes('huggingface') ||
    rule.includes('lmstudio') ||
    rule.includes('llamacpp') ||
    rule.includes('vllm') ||
    tags.includes('huggingface') ||
    tags.includes('llm')
  ) {
    return 'huggingface';
  }
  if (
    rule.includes('docker') ||
    rule.includes('orbstack') ||
    rule.includes('colima') ||
    rule.includes('vhdx') ||
    tags.includes('docker') ||
    tags.includes('vm-disk')
  ) {
    return 'docker';
  }

  // 5. Git Worktrees
  if (rule.includes('git') || rule.includes('worktree') || tags.includes('git') || tags.includes('worktree')) {
    return 'git';
  }

  // 6. Xcode / Swift
  if (rule.includes('xcode') || rule.includes('swift') || tags.includes('xcode') || tags.includes('swift')) {
    return 'xcode';
  }

  // 7. Rust / Cargo
  if (rule.includes('rust') || rule.includes('cargo') || tags.includes('rust') || tags.includes('cargo')) {
    return 'rust';
  }

  // 8. Next.js / Vite / JS Frameworks
  if (rule.includes('vite') || tags.includes('vite') || path.includes('.vite')) {
    return 'vite';
  }
  if (
    rule.includes('next') ||
    rule.includes('framework_cache') ||
    rule.includes('angular') ||
    tags.includes('nextjs') ||
    path.includes('/.next')
  ) {
    return 'nextjs';
  }

  // 9. Python / uv / pip / Poetry
  if (
    rule.includes('python') ||
    rule.includes('.uv') ||
    rule.includes('cache.uv') ||
    rule.includes('pip') ||
    rule.includes('poetry') ||
    tags.includes('python') ||
    tags.includes('uv') ||
    tags.includes('venv')
  ) {
    return 'python';
  }

  // 10. MCP Servers (before generic npm fallback so npx MCP caches get MCP badge!)
  if (rule.includes('mcp') || tags.includes('mcp')) {
    return 'mcp';
  }

  // 11. Node / npm / pnpm / yarn / bun
  if (
    rule.includes('node') ||
    rule.includes('pnpm') ||
    rule.includes('npm') ||
    rule.includes('yarn') ||
    rule.includes('bun') ||
    tags.includes('node') ||
    tags.includes('pnpm') ||
    tags.includes('npm') ||
    haystack.includes('node_modules')
  ) {
    return 'node';
  }

  return 'generic';
}

/**
 * Returns structured tool badge metadata `{ id, label, color, svg }` for an item.
 */
export function getItemToolMeta(item) {
  const id = detectItemToolId(item);
  return TOOL_BADGES[id] || TOOL_BADGES.generic;
}

/**
 * Renders a crisp framed AI Agent / Dev Tool SVG badge element for an item.
 */
export function getItemToolIcon(item, className = '') {
  const meta = getItemToolMeta(item);
  const extra = className ? ` ${escapeHtml(className)}` : '';
  return `<span class="tool-badge tool-badge-${escapeHtml(meta.id)}${extra}" style="--tool-color:${escapeHtml(meta.color)}" title="${escapeHtml(meta.label)}" aria-hidden="true">${meta.svg}</span>`;
}
