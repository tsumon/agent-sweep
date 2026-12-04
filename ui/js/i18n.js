// Bilingual i18n loader with instant live switching and OS/browser auto-detection.

const SUPPORTED_LANGS = ['zh-CN', 'en'];
const dictionaries = new Map();
let currentLang = 'en';

function normalizeLang(input) {
  if (!input || input === 'auto') {
    const nav = (navigator.language || navigator.userLanguage || 'en').toLowerCase();
    return nav.startsWith('zh') ? 'zh-CN' : 'en';
  }
  if (String(input).toLowerCase().startsWith('zh')) return 'zh-CN';
  return 'en';
}

async function loadLocaleFile(lang) {
  if (dictionaries.has(lang)) return dictionaries.get(lang);
  const res = await fetch(`./locales/${lang}.json`);
  if (!res.ok) {
    throw new Error(`Failed to load locale ${lang}: HTTP ${res.status}`);
  }
  const data = await res.json();
  dictionaries.set(lang, data);
  return data;
}

export async function initI18n(configuredLang = 'auto') {
  const target = normalizeLang(configuredLang);
  await Promise.all(SUPPORTED_LANGS.map((l) => loadLocaleFile(l).catch(() => ({}))));
  currentLang = target;
  document.documentElement.lang = target === 'zh-CN' ? 'zh-CN' : 'en';
  return currentLang;
}

export async function setLanguage(langPreference) {
  const target = normalizeLang(langPreference);
  if (!dictionaries.has(target)) {
    await loadLocaleFile(target);
  }
  currentLang = target;
  document.documentElement.lang = target === 'zh-CN' ? 'zh-CN' : 'en';
  applyStaticTranslations();
  return currentLang;
}

export function getLang() {
  return currentLang;
}

function resolveKey(dict, key) {
  if (!dict) return undefined;
  const parts = key.split('.');
  let cur = dict;
  for (const part of parts) {
    if (cur && typeof cur === 'object' && part in cur) {
      cur = cur[part];
    } else {
      return undefined;
    }
  }
  return cur;
}

export function t(key, vars = null) {
  let raw = resolveKey(dictionaries.get(currentLang), key);
  if (raw === undefined) {
    raw = resolveKey(dictionaries.get('en'), key);
  }
  if (typeof raw !== 'string') {
    return key;
  }
  if (!vars) return raw;
  return raw.replace(/\{(\w+)\}/g, (_, k) =>
    Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : `{${k}}`
  );
}

export function getGuidance(guidanceKey) {
  const dict = dictionaries.get(currentLang) || dictionaries.get('en') || {};
  const fallbackDict = dictionaries.get('en') || {};
  const map = dict.guidance || {};
  const fallbackMap = fallbackDict.guidance || {};
  const entry =
    (guidanceKey && map[guidanceKey]) ||
    (guidanceKey && fallbackMap[guidanceKey]) ||
    map.generic_advisory ||
    fallbackMap.generic_advisory || {
      title: guidanceKey || 'Advisory',
      steps: ''
    };
  return entry;
}

export function formatSafetyReason(reason) {
  if (!reason || typeof reason !== 'object') {
    return { message: '', detail: '' };
  }
  const code = String(reason.code || '').trim().toLowerCase();
  const dict = dictionaries.get(currentLang) || dictionaries.get('en') || {};
  const fallbackDict = dictionaries.get('en') || {};
  const entry =
    (code && dict.safetyReasons?.[code]) ||
    (code && fallbackDict.safetyReasons?.[code]) ||
    null;

  const message = entry?.message || reason.message || reason.code || '';
  const detail = reason.detail || entry?.detail || '';
  return { message, detail };
}

export function formatDoctorNotice(notice) {
  if (!notice || typeof notice !== 'object') {
    return { title: '', detail: '' };
  }
  const code = String(notice.code || '').trim().toLowerCase();
  const dict = dictionaries.get(currentLang) || dictionaries.get('en') || {};
  const fallbackDict = dictionaries.get('en') || {};
  const entry =
    (code && dict.doctorNotices?.[code]) ||
    (code && fallbackDict.doctorNotices?.[code]) ||
    null;

  const title = entry?.title || notice.title || code;
  // In zh-CN, prefer localized detail when code is matched; keep raw backend detail if it carries a concrete disk path.
  let detail = notice.detail || entry?.detail || '';
  if (currentLang === 'zh-CN' && entry?.detail) {
    if (code === 'vm_disk_compaction' && notice.detail && /Docker\.raw|data\.img|\.vhdx/i.test(notice.detail)) {
      const pathMatch = notice.detail.match(/^(\S+)/);
      detail = pathMatch ? `${pathMatch[1]} — ${entry.detail}` : entry.detail;
    } else {
      detail = entry.detail;
    }
  }
  return { title, detail };
}

export function applyStaticTranslations(root = document) {
  const nodes = root.querySelectorAll('[data-i18n]');
  for (const el of nodes) {
    const key = el.getAttribute('data-i18n');
    if (key) {
      el.textContent = t(key);
    }
  }
}
