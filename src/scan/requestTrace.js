// src/scan/requestTrace.js
// Follows the worker's own fetch() calls through webRequest. fetch() hides what the scanner needs:
// redirect: 'manual' only returns an opaque response (status 0, no Location), and Set-Cookie is
// never exposed. webRequest sees every hop (status + Location) and, with 'extraHeaders', Set-Cookie.

const MAX_HOPS = 10;
const OWN_REQUESTS = { urls: ['<all_urls>'], tabId: -1 }; // the worker's requests, never a tab's

const pending = new Map(); // url -> entry waiting for its first request event
const byRequest = new Map(); // requestId -> entry (redirect hops keep the same requestId)

if (globalThis.chrome?.webRequest) {
  chrome.webRequest.onBeforeRequest.addListener((d) => {
    if (byRequest.has(d.requestId)) return; // a later hop of a request that is already bound
    const entry = pending.get(d.url);
    if (!entry || entry.requestId) return;
    entry.requestId = d.requestId;
    byRequest.set(d.requestId, entry);
  }, OWN_REQUESTS);

  chrome.webRequest.onBeforeRedirect.addListener((d) => {
    const entry = byRequest.get(d.requestId);
    if (entry && entry.hops.length < MAX_HOPS) entry.hops.push({ status: d.statusCode, url: d.url });
  }, OWN_REQUESTS);

  // The final response (or the error) closes the trace; earlier hops arrived before it on the same channel.
  const settle = (d) => byRequest.get(d.requestId)?.resolve();
  chrome.webRequest.onResponseStarted.addListener(settle, OWN_REQUESTS);
  chrome.webRequest.onErrorOccurred.addListener(settle, OWN_REQUESTS);

  try {
    chrome.webRequest.onHeadersReceived.addListener((d) => {
      const entry = byRequest.get(d.requestId);
      if (!entry?.cookies) return;
      for (const header of d.responseHeaders || []) {
        if (header.name.toLowerCase() === 'set-cookie' && header.value) entry.cookies.push(...header.value.split('\n'));
      }
    }, OWN_REQUESTS, ['responseHeaders', 'extraHeaders']);
  } catch { /* webRequest without extraHeaders: cookie checks are skipped */ }
}

/**
 * Call right before fetch(url); call settle() (or end()) once fetch resolved or threw.
 * entry.hops: [{ status, url }] for every redirect response (max 10); entry.cookies: Set-Cookie values.
 */
export function traceRequest(url, { cookies = false } = {}) {
  const key = String(url).split('#')[0];
  const entry = { requestId: null, hops: [], cookies: cookies ? [] : null };
  entry.done = new Promise((resolve) => { entry.resolve = resolve; });
  pending.set(key, entry);
  return {
    entry,
    // fetch() can resolve before the webRequest events reach the worker: wait for them (bounded).
    async settle(ms = 1000) {
      if (entry.requestId) await Promise.race([entry.done, new Promise((r) => setTimeout(r, ms))]);
      return this.end();
    },
    end() {
      if (pending.get(key) === entry) pending.delete(key);
      if (entry.requestId) byRequest.delete(entry.requestId);
      return entry;
    },
  };
}
