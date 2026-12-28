// App-wide context: route, surface/layout, preferences and the scan hooks.
// Screens read everything through useApp(); App.jsx builds the value.
import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { localGet, localSet, onStorage } from './chrome.js';

export const AppContext = createContext(null);
export const useApp = () => useContext(AppContext);

// ── surface ─────────────────────────────────────────────────────────────────
// popup: toolbar popup, 800x600 (index.html) · panel: side panel 320-560 (?view=panel) · tab: full tab (?view=tab)
export const SURFACE = (() => {
  const v = new URLSearchParams(location.search).get('view');
  return v === 'panel' || v === 'tab' ? v : 'popup';
})();

/** true at >= 760px: two panes (list + detail); below: one column with inline details. */
export function useWide() {
  const [wide, setWide] = useState(() => matchMedia('(min-width:760px)').matches);
  useEffect(() => {
    const mq = matchMedia('(min-width:760px)');
    const h = () => setWide(mq.matches);
    mq.addEventListener('change', h);
    return () => mq.removeEventListener('change', h);
  }, []);
  return wide;
}

// ── route ───────────────────────────────────────────────────────────────────
// Hash routing: #security, #links, #diff/<scanId> ... so "Open in a tab" and screenshots can deep-link.
export const VIEWS = ['home', 'security', 'site', 'links', 'network', 'history', 'diff', 'report', 'send'];
const TAB_KEY = 'web_scanner_tab';

function readHash() {
  const [view, ...rest] = location.hash.slice(1).split('/');
  if (VIEWS.includes(view)) return { view, arg: rest.length ? decodeURIComponent(rest.join('/')) : null };
  let last = 'security';
  try { last = localStorage.getItem(TAB_KEY) === 'links' ? 'links' : 'security'; } catch {}
  return { view: last, arg: null };
}

/** { view, arg, go(view, arg?), back() } ; go pushes a history entry, so the browser Back button works in a tab. */
export function useRoute() {
  const [route, setRoute] = useState(readHash);
  useEffect(() => {
    const h = () => setRoute(readHash());
    addEventListener('hashchange', h);
    return () => removeEventListener('hashchange', h);
  }, []);
  const go = useCallback((view, arg = null) => {
    if (view === 'security' || view === 'links') { try { localStorage.setItem(TAB_KEY, view); } catch {} }
    const hash = '#' + view + (arg != null ? '/' + encodeURIComponent(arg) : '');
    if (location.hash === hash) setRoute({ view, arg });
    else location.hash = hash;
    window.scrollTo?.(0, 0);
  }, []);
  const back = useCallback(() => history.back(), []);
  return { ...route, go, back };
}

// ── preferences ─────────────────────────────────────────────────────────────
// theme: 'system' (no data-theme, follows the OS) | 'dark' | 'light'. Saved per device, shared by all surfaces.
const THEME_KEY = 'web_scanner_theme';
const LANG_KEY = 'web_scanner_lang';
const readTheme = () => { try { const v = localStorage.getItem(THEME_KEY); return v === 'dark' || v === 'light' ? v : 'system'; } catch { return 'system'; } };

export function applyTheme(theme) {
  if (theme === 'dark' || theme === 'light') document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}

export function usePrefs(initialLang) {
  const [lang, setLangState] = useState(initialLang);
  const [theme, setThemeState] = useState(readTheme);
  useEffect(() => { document.documentElement.lang = lang; }, [lang]);
  useEffect(() => { applyTheme(theme); }, [theme]);
  // another surface (popup / panel / tab) changed it
  useEffect(() => {
    const h = (e) => {
      if (e.key === LANG_KEY && (e.newValue === 'en' || e.newValue === 'tr')) setLangState(e.newValue);
      if (e.key === THEME_KEY) setThemeState(readTheme());
    };
    addEventListener('storage', h);
    return () => removeEventListener('storage', h);
  }, []);
  const setLang = useCallback((l) => { try { localStorage.setItem(LANG_KEY, l); } catch {} setLangState(l); }, []);
  const setTheme = useCallback((th) => { try { localStorage.setItem(THEME_KEY, th); } catch {} setThemeState(th); }, []);
  return { lang, setLang, theme, setTheme };
}

// ── link scan settings (Scan settings sheet) ────────────────────────────────
// Stored UI-side and passed as `options` to links.start(url, options).
// source 'sitemap': url is the site, the engine finds the sitemap (robots.txt Sitemap: lines, /sitemap.xml).
// source 'list': urls[] are checked, links on them are not followed; pass urls[0] as url.
// `sitemapUrl` is UI-only (ignored by start_scan); `external` off makes the engine skip links to other sites.
// v2: old saved records held the pre-1.3 concurrency/delay values; a new key makes the defaults apply once
const OPTIONS_KEY = 'web_scanner_link_options_v2';
export const DEFAULT_SCAN_OPTIONS = {
  source: 'crawl', urls: [], sitemapUrl: '', maxUrls: 0, maxConcurrency: 10, delay: 0, timeout: 10000,
  excludeFolders: [], external: true,
};

/** [options, setOptions(patch)] persisted in chrome.storage.local. */
export function useScanOptions() {
  const [options, setOptions] = useState(DEFAULT_SCAN_OPTIONS);
  useEffect(() => { localGet(OPTIONS_KEY).then((o) => o && setOptions({ ...DEFAULT_SCAN_OPTIONS, ...o })); }, []);
  const update = useCallback((patch) => setOptions((o) => {
    const next = { ...o, ...patch };
    localSet(OPTIONS_KEY, next);
    return next;
  }), []);
  return [options, update];
}

// ── fix platform ────────────────────────────────────────────────────────────
// The platform the user last picked in a finding's fix (report detail, Export > Copy all fixes).
const PLATFORM_KEY = 'web_scanner_fix_platform';
export function useFixPlatform() {
  const [plat, setPlat] = useState(null);
  useEffect(() => {
    localGet(PLATFORM_KEY).then((p) => p && setPlat(p));
    return onStorage('local', PLATFORM_KEY, setPlat);
  }, []);
  const choose = useCallback((p) => { setPlat(p); localSet(PLATFORM_KEY, p); }, []);
  return [plat, choose];
}
