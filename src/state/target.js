// Scan target: the open tab's address and validation of what the user typed.
import { useEffect, useState } from 'react';
import { hasChrome } from './chrome.js';

const BROWSER_PAGE = /^(chrome|chrome-extension|chrome-search|chrome-untrusted|devtools|edge|brave|opera|vivaldi|about|view-source):/i;

/**
 * Checks a typed or tab address.
 * @returns {{ url: string, host: string } | { error: 'empty'|'invalid_url'|'chrome_page' }}  error -> i18n 'err.' + error
 */
export function checkTarget(raw) {
  const value = String(raw || '').trim();
  if (!value) return { error: 'empty' };
  if (BROWSER_PAGE.test(value)) return { error: 'chrome_page' };
  if (/\s/.test(value)) return { error: 'invalid_url' };
  // "host:8080" has no scheme; "ftp://" or "mailto:" do (and are rejected below)
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) || /^(mailto|javascript|data|tel|blob):/i.test(value);
  const withScheme = hasScheme ? value : `https://${value}`;
  let u;
  try { u = new URL(withScheme); } catch { return { error: 'invalid_url' }; }
  if (!/^https?:$/.test(u.protocol) || !u.hostname || (!u.hostname.includes('.') && u.hostname !== 'localhost')) return { error: 'invalid_url' };
  // the Web Store blocks extensions too
  if (u.hostname === 'chromewebstore.google.com' || (u.hostname === 'chrome.google.com' && u.pathname.startsWith('/webstore'))) return { error: 'chrome_page' };
  return { url: u.href, host: u.hostname };
}

export const hostOf = (url) => { try { return new URL(url).hostname; } catch { return ''; } };
export const sameOrigin = (a, b) => { try { return new URL(a).origin === new URL(b).origin; } catch { return false; } };

/** Path of a URL relative to its host: "/blog/" ; external links keep their host ("partners.example.net/old"). */
export function relPath(url, baseHost) {
  try {
    const u = new URL(url);
    const p = u.pathname + u.search + u.hash;
    return u.hostname === baseHost ? p : u.hostname + (p === '/' ? '' : p);
  } catch {
    return url;
  }
}

// The full-tab surface (index.html?view=tab) is itself the active tab: the extension's own pages count as no tab.
function readActiveTab() {
  return new Promise((resolve) => {
    if (!hasChrome || !chrome.tabs?.query) return resolve(null);
    const own = chrome.runtime.getURL('');
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      const t = tabs?.[0];
      resolve(t && !(t.url || '').startsWith(own) ? t : null);
    });
  });
}

/**
 * The active tab of the current window, kept live (side panel follows tab switches and navigations).
 * url is '' when Chrome hides it (no host access yet in the side panel) or outside the extension.
 * @returns {{ url: string, host: string, tabId: number|null }}
 */
export function useActiveTab() {
  const [tab, setTab] = useState({ url: '', host: '', tabId: null });
  useEffect(() => {
    if (!hasChrome || !chrome.tabs) return;
    let alive = true;
    const refresh = () => readActiveTab().then((t) => {
      if (alive) setTab({ url: t?.url || '', host: hostOf(t?.url || ''), tabId: t?.id ?? null });
    });
    const onUpdated = (id, info, t) => { if (t?.active && (info.url || info.status === 'complete')) refresh(); };
    refresh();
    chrome.tabs.onActivated?.addListener(refresh);
    chrome.tabs.onUpdated?.addListener(onUpdated);
    chrome.windows?.onFocusChanged?.addListener(refresh);
    chrome.permissions?.onAdded?.addListener(refresh);
    return () => {
      alive = false;
      chrome.tabs.onActivated?.removeListener(refresh);
      chrome.tabs.onUpdated?.removeListener(onUpdated);
      chrome.windows?.onFocusChanged?.removeListener(refresh);
      chrome.permissions?.onAdded?.removeListener(refresh);
    };
  }, []);
  return tab;
}

/** Tab id to hand to start_security_scan: only when the open tab shows the site being scanned (DOM checks read it). */
export async function tabIdFor(targetUrl) {
  const t = await readActiveTab();
  return t?.url && sameOrigin(t.url, targetUrl) ? t.id : null;
}
