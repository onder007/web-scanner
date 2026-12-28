// Thin wrappers over chrome.* for the UI. Everything degrades to a no-op outside the extension
// (vite dev page), so screens render without crashing there.

export const hasChrome = typeof chrome !== 'undefined' && !!chrome.runtime?.id;

/** Sends a message to the background. Resolves with the reply, or { ok:false, error:'start_failed' } on a dead port. */
export function send(action, payload = {}) {
  if (!hasChrome) return Promise.resolve({ ok: false, error: 'start_failed' });
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ action, ...payload }, (res) => {
        if (chrome.runtime.lastError) resolve({ ok: false, error: 'start_failed' });
        else resolve(res ?? { ok: false, error: 'start_failed' });
      });
    } catch {
      resolve({ ok: false, error: 'start_failed' });
    }
  });
}

/** Subscribes to background events ({ event, data }). Returns the unsubscribe function. */
export function onEvent(handler) {
  if (!hasChrome) return () => {};
  const listener = (msg) => { if (msg?.event) handler(msg.event, msg.data); };
  chrome.runtime.onMessage.addListener(listener);
  return () => chrome.runtime.onMessage.removeListener(listener);
}

/**
 * Asks for host access. MUST be called synchronously inside the click handler (user gesture):
 * call it first, before any await, then wait for the promise.
 *   onClick={() => { const granted = requestHostAccess(); granted.then(ok => ...) }}
 * The start/toggle functions of the scan hooks already do this, so call them straight from onClick.
 */
export function requestHostAccess() {
  if (!hasChrome || !chrome.permissions?.request) return Promise.resolve(true);
  try {
    return chrome.permissions.request({ origins: ['*://*/*'] }).catch(() => false);
  } catch {
    return Promise.resolve(false);
  }
}

// Small UI-only records (scan target and time) shared by popup, side panel and tab.
export async function sessionGet(key) {
  if (!hasChrome || !chrome.storage?.session) return null;
  try { return (await chrome.storage.session.get(key))[key] ?? null; } catch { return null; }
}
export function sessionSet(key, value) {
  if (!hasChrome || !chrome.storage?.session) return;
  chrome.storage.session.set({ [key]: value }).catch(() => {});
}

export async function localGet(key) {
  if (!hasChrome || !chrome.storage?.local) {
    try { return JSON.parse(localStorage.getItem(key)); } catch { return null; }
  }
  try { return (await chrome.storage.local.get(key))[key] ?? null; } catch { return null; }
}
export function localSet(key, value) {
  if (!hasChrome || !chrome.storage?.local) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch {}
    return;
  }
  chrome.storage.local.set({ [key]: value }).catch(() => {});
}

/** Calls cb(newValue) when `key` changes in chrome.storage (area: 'local' | 'session' | 'sync'). */
export function onStorage(area, key, cb) {
  if (!hasChrome || !chrome.storage?.onChanged) return () => {};
  const l = (changes, a) => { if (a === area && changes[key]) cb(changes[key].newValue); };
  chrome.storage.onChanged.addListener(l);
  return () => chrome.storage.onChanged.removeListener(l);
}

export const extUrl = (path) => (hasChrome ? chrome.runtime.getURL(path) : path);
export const appVersion = () => (hasChrome ? chrome.runtime.getManifest().version : '');

/** Opens a new tab (extension page or site). */
export function openTab(url) {
  if (hasChrome && chrome.tabs?.create) chrome.tabs.create({ url });
  else window.open(url, '_blank', 'noopener');
}
