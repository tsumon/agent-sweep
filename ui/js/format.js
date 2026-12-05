// Formatting & XSS-safe HTML escaping utilities.
import { t, getLang } from './i18n.js';

const HTML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;'
};

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

/**
 * Escapes untrusted strings (especially arbitrary filesystem paths or CLI output)
 * before interpolation into HTML templates.
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value).replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

/**
 * Splits a byte count into `{ value, unit }` using binary-friendly IEC units (B / KB / MB / GB / TB)
 * so Hero displays can render large tabular numerals alongside crisp muted units.
 */
export function splitFormattedBytes(bytes, decimals = 1) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) {
    return { value: '0', unit: 'B' };
  }
  if (n < 1024) {
    return { value: String(Math.round(n)), unit: 'B' };
  }

  const k = 1024;
  const idx = Math.min(Math.floor(Math.log(n) / Math.log(k)), BYTE_UNITS.length - 1);
  const val = n / Math.pow(k, idx);
  const dp = idx >= 3 ? Math.max(decimals, val < 10 ? 2 : 1) : val >= 100 ? 0 : decimals;
  return {
    value: val.toFixed(dp),
    unit: BYTE_UNITS[idx]
  };
}

/**
 * Human-readable byte formatter using IEC/standard binary-friendly units (B / KB / MB / GB / TB).
 */
export function formatBytes(bytes, decimals = 1) {
  const { value, unit } = splitFormattedBytes(bytes, decimals);
  return `${value} ${unit}`;
}

export function formatCount(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return '0';
  const rounded = Math.round(n);
  try {
    return new Intl.NumberFormat(getLang() === 'zh-CN' ? 'zh-CN' : 'en-US').format(rounded);
  } catch {
    return String(rounded);
  }
}

export function formatDuration(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n < 0) return '0 ms';
  if (n < 1000) return `${Math.round(n)} ms`;
  if (n < 60_000) return `${(n / 1000).toFixed(1)} s`;
  const mins = Math.floor(n / 60_000);
  const secs = Math.round((n % 60_000) / 1000);
  return `${mins}m ${secs}s`;
}

function toTimestampMs(msOrIso) {
  if (typeof msOrIso === 'number' && Number.isFinite(msOrIso)) {
    return msOrIso;
  }
  if (typeof msOrIso === 'string' && msOrIso) {
    const parsed = Date.parse(msOrIso);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return null;
}

export function formatRelativeTime(msOrIso) {
  const ts = toTimestampMs(msOrIso);
  if (ts === null) return '—';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return t('time.justNow');
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return t('time.minutesAgo', { n: mins });
  const hours = Math.floor(mins / 60);
  if (hours < 24) return t('time.hoursAgo', { n: hours });
  const days = Math.floor(hours / 24);
  if (days < 14) return t('time.daysAgo', { n: days });
  const weeks = Math.floor(days / 7);
  if (days < 60) return t('time.weeksAgo', { n: weeks });
  const months = Math.floor(days / 30);
  if (months < 12) return t('time.monthsAgo', { n: months });
  return t('time.yearsAgo', { n: Math.floor(days / 365) });
}

export function formatDateTime(msOrIso) {
  const ts = toTimestampMs(msOrIso);
  if (ts === null) return '—';
  try {
    return new Intl.DateTimeFormat(getLang() === 'zh-CN' ? 'zh-CN' : 'en-US', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    }).format(new Date(ts));
  } catch {
    return new Date(ts).toISOString();
  }
}

/**
 * Truncates long paths in the middle while preserving the root prefix and leaf segment.
 */
export function middleEllipsis(str, maxLen = 58) {
  if (!str) return '';
  const s = String(str);
  if (s.length <= maxLen) return s;
  const keepTail = Math.max(16, Math.floor(maxLen * 0.52));
  const keepHead = Math.max(10, maxLen - keepTail - 1);
  return `${s.slice(0, keepHead)}…${s.slice(-keepTail)}`;
}

/**
 * Normalizes CleanStrategy fields across camelCase/snake_case serialization variants.
 */
export function normalizeStrategy(strategy) {
  if (!strategy || typeof strategy !== 'object') {
    return { kind: 'trash' };
  }
  return {
    kind: strategy.kind || 'trash',
    program: strategy.program || '',
    args: Array.isArray(strategy.args) ? strategy.args : [],
    previewCmd: strategy.previewCmd || strategy.preview_cmd || '',
    guidanceKey: strategy.guidanceKey || strategy.guidance_key || ''
  };
}
