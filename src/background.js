// background.js - Chrome Extension Service Worker
import { analyzeSecurityHeaders, checkHttps } from './security/headerDetector.js';
import { analyzeCookies } from './security/cookieDetector.js';
import { detectMixedContent } from './security/mixedContentDetector.js';
import { detectSensitiveResources, detectBrokenLinkHijacking } from './security/sensitiveResourceDetector.js';
import {
  detectSqliRiskFromParams,
  detectSqliRiskFromForms,
  detectXssRiskFromScripts,
  detectXssRiskFromParams,
} from './security/passiveInputDetector.js';
import { readText } from './scan/readText.js';
import { createFinding, sortFindings, summarizeFindings } from './security/findingsModel.js';
import { detectVulnerableLibraries } from './security/jsLibraryDetector.js';
import { detectHeaderDisclosure, detectMetaDisclosure, detectDnsPrefetchLeakage } from './security/infoDisclosureDetector.js';
import { analyzeCors } from './security/corsDetector.js';
import { detectMissingSri } from './security/sriDetector.js';
import { detectTabnapping } from './security/tabnappingDetector.js';
import { detectOpenRedirect, detectOpenRedirectInForms } from './security/openRedirectDetector.js';
import { analyzeFormSecurity } from './security/formSecurityDetector.js';
import { analyzeRobotsTxt, checkSecurityTxt, checkHttpToHttpsRedirect } from './security/robotsTxtAnalyzer.js';
import { detectSecrets } from './security/secretDetector.js';
import { detectWaf } from './security/wafDetector.js';
import { detectTechStack } from './security/techStackDetector.js';
import { detectErrorTraces } from './security/errorTraceDetector.js';
import { detectDomXssSinks } from './security/domXssDetector.js';
import { analyzeDnsEmailSecurity } from './security/dnsEmailDetector.js';
import { mineEndpointsFromScripts } from './security/jsEndpointMiner.js';
import { detectExposedSourceMaps } from './security/sourceMapDetector.js';
import { analyzeClientStorage } from './security/clientStorageDetector.js';
import { analyzePostMessageSecurity } from './security/postMessageDetector.js';
import { evaluateCspDeep } from './security/cspEvaluator.js';
import { analyzeSupplyChainTrackers } from './security/supplyChainDetector.js';
import { saveScanToHistory, saveLinkScanToHistory, diffWithPrevious } from './storage/historyDb.js';
import { traceRequest } from './scan/requestTrace.js';
import { extractLinks, isPrivateTarget } from './scan/links.js';
import { discoverSitemapUrls } from './scan/sitemap.js';
import {
  SITE_SECURITY_PAGE_CAP, pageSecurityFindings, emptySiteSecurity, addPageFindings, summarizeSiteSecurity,
} from './scan/siteSecurity.js';

// ── Shared Helpers ──────────────────────────────────────────────────────────
const ALL_SITES = { origins: ['*://*/*'] };
const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

// Resolves to `fallback` when `promise` takes longer than `ms` (the work itself is not cancelled).
function withTimeout(promise, ms, fallback) {
  promise.catch(() => {});
  return Promise.race([promise, sleep(ms).then(() => fallback)]);
}

function hasHostAccess() {
  return chrome.permissions.contains(ALL_SITES).catch(() => false);
}

// Adds https:// when the scheme is missing; returns null for anything that is not a usable http(s) URL.
function normalizeTargetUrl(raw) {
  let value = String(raw || '').trim();
  if (!value || /\s/.test(value)) return null; // Chrome's parser would accept "my site.com"
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) && !/^https?:\/\//i.test(value)) return null;
  if (!/^https?:\/\//i.test(value)) value = 'https://' + value;
  try {
    const u = new URL(value);
    return u.hostname ? u.href : null;
  } catch {
    return null;
  }
}

async function getTabUrl(tabId) {
  if (!tabId) return null;
  try {
    return new URL((await chrome.tabs.get(tabId)).url);
  } catch {
    return null;
  }
}

// www.example.com and example.com are the same site.
function siteKeyOf(host) {
  return String(host || '').toLowerCase().replace(/^www\./, '');
}

// ── Options Page Toggles (chrome.storage.sync 'securitySettings') ───────────
const DEFAULT_SECURITY_SETTINGS = {
  enableDomXss: true,
  enableSecrets: true,
  enableWaf: true,
  enableTechStack: true,
  enableErrorTrace: true,
};
let securitySettings = { ...DEFAULT_SECURITY_SETTINGS };

const settingsReady = chrome.storage.sync.get(['securitySettings']).then((result) => {
  securitySettings = { ...DEFAULT_SECURITY_SETTINGS, ...result.securitySettings };
}).catch(() => {});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'sync' && changes.securitySettings) {
    securitySettings = { ...DEFAULT_SECURITY_SETTINGS, ...changes.securitySettings.newValue };
  }
});

// ── Network Inspector State ─────────────────────────────────────────────────
const networkLogs = [];
const MAX_NETWORK_LOGS = 200;
let isNetworkLoggingEnabled = false;
let networkTargetHost = '';
let networkTargetTabId = null;

const networkStateReady = chrome.storage.local.get(['isNetworkLoggingEnabled', 'networkTargetHost', 'networkTargetTabId']).then((res) => {
  if (res.isNetworkLoggingEnabled !== undefined) isNetworkLoggingEnabled = res.isNetworkLoggingEnabled;
  if (res.networkTargetHost) networkTargetHost = res.networkTargetHost;
  if (res.networkTargetTabId) networkTargetTabId = res.networkTargetTabId;
}).catch(() => {});

async function toggleNetworkLogging(request) {
  const enable = request.enabled !== undefined ? Boolean(request.enabled) : !isNetworkLoggingEnabled;
  if (enable && !(await hasHostAccess())) {
    return { ok: false, error: 'permission_denied', isNetworkLoggingEnabled, networkTargetHost };
  }
  if (request.targetUrl) {
    try {
      networkTargetHost = new URL(request.targetUrl).hostname;
    } catch {}
  }
  if (enable && !networkTargetHost) {
    return { ok: false, error: 'no_site', isNetworkLoggingEnabled, networkTargetHost };
  }
  isNetworkLoggingEnabled = enable;
  if (request.tabId) {
    // Only follow a tab that shows the target site, never an unrelated one.
    const tabUrl = await getTabUrl(request.tabId);
    networkTargetTabId = tabUrl && siteKeyOf(tabUrl.hostname) === siteKeyOf(networkTargetHost) ? request.tabId : null;
  }
  chrome.storage.local.set({ isNetworkLoggingEnabled, networkTargetHost, networkTargetTabId });
  return { ok: true, isNetworkLoggingEnabled, networkTargetHost };
}

// ── Dead Link Crawler State ─────────────────────────────────────────────────
// Everything lives in `crawl` and is mirrored to chrome.storage.session, so a worker
// restart (idle kill, fetch slower than 30 s) resumes the scan instead of losing it.
const CRAWL_STATE_KEY = 'crawlState';
const MAX_HTML_BYTES = 5 * 1024 * 1024;
const TRACKING_PARAM = /^(utm_\w+|fbclid|gclid|msclkid)$/i;
const MAX_SOURCES = 50; // source pages kept per link
const MAX_NOT_QUEUED = 100000; // distinct URLs counted after the cap (memory bound)
// Scans have no URL limit unless the user sets one. Not Infinity: the cap is persisted as JSON.
const NO_LIMIT = Number.MAX_SAFE_INTEGER;
const SCAN_SOURCES = ['crawl', 'sitemap', 'list'];
// HTTP/2 responses have no reason phrase, so statusText is filled in for the common codes.
const STATUS_TEXT = {
  200: 'OK', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 307: 'Temporary Redirect',
  308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
  405: 'Method Not Allowed', 408: 'Request Timeout', 410: 'Gone', 429: 'Too Many Requests',
  500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout',
};

const emptyStats = () => ({
  totalUrls: 0,
  scannedUrls: 0,
  successes: 0,
  redirects: 0,
  error404: 0,
  error4xx: 0,
  error500: 0,
  networkErrors: 0,
});

function newCrawl(id = 0) {
  return {
    id,
    status: 'idle',
    options: { maxConcurrency: 1, timeout: 10000, delay: 0, maxUrls: 0, excludeFolders: [], source: 'crawl' },
    siteKey: '',
    cap: 0,
    capLogged: false,
    queue: [],
    inFlight: new Map(),
    visited: new Set(),
    notQueued: new Set(), // distinct URLs found after the cap was reached
    sources: {}, // url -> [{ page, text, tag }]
    siteSec: null, // site-wide security aggregate (see scan/siteSecurity.js)
    diff: null,
    results: [],
    stats: emptyStats(),
  };
}

// Results carry their source pages; sources keep growing after a result is emitted.
const withSources = (r) => ({ ...r, sources: crawl.sources[r.url] || [] });
const siteSecurityState = () => crawl.siteSec && summarizeSiteSecurity(crawl.siteSec);

let crawl = newCrawl();
let crawlAbort = new AbortController();
let nextRequestAt = 0; // shared rate limiter for all concurrent requests
let keepAliveTimer = null;
let persistTimer = null;

const crawlReady = chrome.storage.session.get([CRAWL_STATE_KEY]).then((res) => {
  const saved = res[CRAWL_STATE_KEY];
  if (!saved) return;
  crawl = {
    ...saved,
    visited: new Set(saved.visited),
    notQueued: new Set(saved.notQueued || []),
    sources: saved.sources || {},
    inFlight: new Map(),
    queue: [...saved.inFlight, ...saved.queue],
  };
  if (crawl.status === 'running' || crawl.status === 'paused') {
    startKeepAlive();
    sendLog('Background worker restarted; scan state restored.', 'warning');
    processQueue();
  }
}).catch((error) => {
  // Broken record: say why in the log instead of losing the scan silently
  console.warn('Scan state could not be restored:', error);
  sendLog(`Saved scan state could not be restored (${error?.message || error}). Start the scan again.`, 'warning');
});

// ── Unified Extension Message Router ────────────────────────────────────────
const messageHandlers = {
  // ── Dead Link Scanner Actions ──
  start_scan: (request) => startScan(request.url, request.options),

  pause_scan: () => {
    if (crawl.status === 'running') {
      crawl.status = 'paused';
      persistCrawl(true);
      sendLog('Crawling paused', 'warning');
    }
    return { ok: true, status: crawl.status };
  },

  resume_scan: () => {
    if (crawl.status === 'paused') {
      crawl.status = 'running';
      sendLog('Crawling resumed', 'success');
      processQueue();
    }
    return { ok: true, status: crawl.status };
  },

  stop_scan: () => {
    stopScan();
    return { ok: true, status: crawl.status };
  },

  get_state: () => ({
    status: crawl.status,
    stats: crawl.stats,
    results: crawl.results.map(withSources),
    notQueued: crawl.notQueued.size,
    source: crawl.options.source || 'crawl',
    siteSecurity: siteSecurityState(),
    diff: crawl.diff,
  }),

  // ── Security Scanner Actions ──
  start_security_scan: (request) => startSecurityScan(request.tabId, request.url),

  stop_security_scan: () => {
    if (secIsRunning) {
      secScanId++; // the running scan drops out at its next check
      secIsRunning = false;
      persistSecurity();
      emitSecurityLog('Security scan cancelled.', 'warning');
      emitSecurityEvent('security_scan_finished', {
        status: 'cancelled',
        stats: secStats,
        summary: summarizeFindings(secFindings),
      });
    }
    return { ok: true, status: 'stopped' };
  },

  get_security_state: () => ({
    isRunning: secIsRunning,
    findings: sortFindings(secFindings),
    stats: secStats,
    summary: summarizeFindings(secFindings),
    diff: secDiff,
    networkLogs: networkLogs.slice(0, 150),
    isNetworkLoggingEnabled,
    networkTargetHost,
  }),

  toggle_network_logging: (request) => networkStateReady.then(() => toggleNetworkLogging(request)),

  clear_network_logs: () => {
    networkLogs.length = 0;
    return { ok: true, success: true };
  },
};

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  const handler = messageHandlers[request?.action];
  if (!handler) return false;
  Promise.all([crawlReady, secReady])
    .then(() => handler(request))
    .then(sendResponse, (err) => sendResponse({ ok: false, error: err?.message || 'internal_error' }));
  return true;
});

function sendLog(message, type = 'info') {
  chrome.runtime.sendMessage({
    event: 'log',
    data: { message, type, timestamp: new Date().toISOString() }
  }).catch(() => {}); // Ignore error if popup is closed
}

function emitStats() {
  chrome.runtime.sendMessage({
    event: 'stats',
    data: crawl.stats
  }).catch(() => {});
}

function emitResult(result) {
  chrome.runtime.sendMessage({
    event: 'result',
    data: withSources(result)
  }).catch(() => {});
}

// Any extension API call resets the 30 s idle timer, so a running or paused scan keeps the worker alive.
function startKeepAlive() {
  if (!keepAliveTimer) keepAliveTimer = setInterval(() => chrome.runtime.getPlatformInfo(), 20000);
}

function stopKeepAlive() {
  clearInterval(keepAliveTimer);
  keepAliveTimer = null;
}

// The whole state is re-serialized every few seconds and storage.session holds 10 MB.
// A scan too big for that keeps only its issues (and stops being resumable): a stale "running"
// snapshot must never survive, or the next worker start would restart a finished scan.
// IndexedDB with incremental writes is the upgrade path if huge scans need to resume.
const isIssueRow = (r) => r.statusCode === 0 || r.finalStatus >= 400 || (r.chain?.length || 0) > 1;
function slimCrawl() {
  const results = crawl.results.filter(isIssueRow);
  const sources = Object.fromEntries(results.map((r) => [r.url, crawl.sources[r.url] || []]));
  const live = crawl.status === 'running' || crawl.status === 'paused';
  return { ...crawl, results, sources, visited: [], notQueued: [], inFlight: [], queue: [], status: live ? 'stopped' : crawl.status, slim: true };
}

function persistCrawl(now = false) {
  if (persistTimer && !now) return;
  clearTimeout(persistTimer);
  persistTimer = null;
  const write = () => {
    persistTimer = null;
    chrome.storage.session.set({
      [CRAWL_STATE_KEY]: {
        ...crawl, visited: [...crawl.visited], notQueued: [...crawl.notQueued], inFlight: [...crawl.inFlight.values()],
      },
    }).catch(() => {
      if (!crawl.slimLogged) {
        crawl.slimLogged = true;
        sendLog('This scan is too large to back up in full. Keep Chrome open until it finishes; only its issues are kept if the extension restarts.', 'warning');
      }
      return chrome.storage.session.set({ [CRAWL_STATE_KEY]: slimCrawl() })
        .catch(() => chrome.storage.session.remove(CRAWL_STATE_KEY));
    }).catch(() => {});
  };
  if (now) write();
  else persistTimer = setTimeout(write, 3000);
}

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (value === '' || value === null || value === undefined || !Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function clampOptions(userOptions) {
  const o = userOptions || {};
  const folders = Array.isArray(o.excludeFolders) ? o.excludeFolders : String(o.excludeFolders || '').split(',');
  return {
    maxConcurrency: clampInt(o.maxConcurrency, 1, 20, 10),
    timeout: clampInt(o.timeout, 1000, 60000, 10000),
    delay: clampInt(o.delay, 0, 60000, 0),
    maxUrls: clampInt(o.maxUrls, 0, NO_LIMIT, 0), // 0 = no limit
    excludeFolders: folders.map((f) => String(f).trim()).filter(Boolean).slice(0, 100),
    source: SCAN_SOURCES.includes(o.source) ? o.source : 'crawl',
    external: o.external !== false,
  };
}

// List mode: valid, de-duplicated http(s) URLs in the given order.
function normalizeUrlList(raw) {
  const list = Array.isArray(raw) ? raw : [];
  return [...new Set(list.map(normalizeTargetUrl).filter(Boolean))];
}

// The popup may already show "running": a finished event puts it back unless another scan owns the UI.
function rejectCrawlStart(error) {
  if (crawl.status !== 'running' && crawl.status !== 'paused') {
    chrome.runtime.sendMessage({
      event: 'scan_finished',
      data: { ...crawl.stats, status: 'idle', error },
    }).catch(() => {});
  }
  return { ok: false, error };
}

async function startScan(rawUrl, userOptions) {
  const options = clampOptions(userOptions);
  const list = options.source === 'list' ? normalizeUrlList(userOptions?.urls) : [];
  const startUrl = options.source === 'list' ? list[0] : normalizeTargetUrl(rawUrl);
  if (!startUrl) return rejectCrawlStart('invalid_url');
  if (!(await hasHostAccess())) return rejectCrawlStart('permission_denied');
  if (crawl.status === 'running' || crawl.status === 'paused') {
    sendLog('A scan is already running.', 'warning');
    return { ok: false, error: 'already_running' };
  }

  crawlAbort.abort();
  crawlAbort = new AbortController();
  nextRequestAt = 0;
  crawl = {
    ...newCrawl(crawl.id + 1),
    status: 'running',
    options,
    siteKey: siteKeyOf(new URL(startUrl).host),
    cap: options.maxUrls ? Math.max(options.maxUrls, list.length) : NO_LIMIT,
    siteSec: emptySiteSecurity(),
    startUrl,
  };
  const id = crawl.id;

  chrome.runtime.sendMessage({ event: 'scan_started' }).catch(() => {});
  sendLog(`Scan started: ${startUrl}`, 'info');
  startKeepAlive();

  if (options.source === 'list') {
    sendLog(`URL list: ${list.length} URLs (links on these pages are not followed).`, 'info');
    list.forEach((u, i) => enqueue(u, null, null, i === 0));
  } else {
    enqueue(startUrl, null, null, true);
  }
  if (options.source === 'sitemap') {
    // Not persisted until discovery is done: a worker restart here falls back to the previous state.
    const { urls } = await discoverSitemapUrls(startUrl, {
      timeout: options.timeout, signal: crawlAbort.signal, limit: crawl.cap, log: sendLog,
    });
    if (id !== crawl.id) return { ok: true }; // stopped during discovery: scan_finished already sent
    if (urls.length === 0) {
      crawl.status = 'idle';
      crawl.queue = [];
      stopKeepAlive();
      sendLog('No sitemap found (robots.txt Sitemap: lines, /sitemap.xml).', 'error');
      return rejectCrawlStart('sitemap_not_found');
    }
    for (const { url, sitemap } of urls) enqueue(url, null, { page: sitemap, text: '', tag: 'sitemap' });
    sendLog(`Sitemap: ${urls.length} URLs queued.`, 'info');
  }
  persistCrawl(true);
  processQueue();
  return { ok: true };
}

function stopScan() {
  if (crawl.status !== 'running' && crawl.status !== 'paused') return;
  crawl.id++; // results of requests still in flight are dropped
  crawlAbort.abort();
  crawl.queue = [];
  crawl.inFlight.clear();
  finishCrawl('stopped');
}

const isBroken = (r) => r.statusCode === 0 || (r.finalStatus ?? r.statusCode) >= 400;

async function finishCrawl(status) {
  const id = crawl.id;
  crawl.status = status;
  stopKeepAlive();
  persistCrawl(true);
  if (status === 'completed') {
    sendLog(`Crawl finished: ${crawl.stats.scannedUrls} URLs checked.`, 'success');
    if (crawl.startUrl) {
      const saved = await saveLinkScanToHistory(crawl.startUrl, crawl.stats, crawl.results.filter(isBroken).map((r) => r.url));
      const diff = await diffWithPrevious(saved).catch(() => null);
      if (id !== crawl.id) return; // a new scan took over while history was written
      crawl.diff = diff;
      persistCrawl(true);
    }
  } else {
    sendLog('Crawling stopped by user', 'error');
  }
  chrome.runtime.sendMessage({
    event: 'scan_finished',
    data: {
      ...crawl.stats, status, notQueued: crawl.notQueued.size,
      siteSecurity: siteSecurityState(), diff: crawl.diff,
    },
  }).catch(() => {});
}

function addSource(url, source) {
  const list = crawl.sources[url];
  if (!source || !list || list.length >= MAX_SOURCES) return;
  if (list.some((s) => s.page === source.page && s.tag === source.tag && s.text === source.text)) return;
  list.push(source);
}

// Internal URLs (same site as the start URL) are crawled. External ones are only checked. They are not
// requested at all when "Also check external links" is off (options.external false).
// source: { page, text, tag } where the link was found (null for the start URL and list entries).
function enqueue(rawUrl, base, source = null, isStart = false) {
  let u;
  try {
    u = new URL(rawUrl, base || undefined);
  } catch {
    return; // Invalid URL
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
  u.hash = '';
  for (const key of [...u.searchParams.keys()]) {
    if (TRACKING_PARAM.test(key)) u.searchParams.delete(key);
  }
  const url = u.href;

  if (crawl.visited.has(url)) {
    addSource(url, source);
    return;
  }
  if (crawl.options.excludeFolders.some((folder) => url.includes(folder))) return;
  const kind = siteKeyOf(u.host) === crawl.siteKey ? 'internal' : 'external';
  if (kind === 'external' && crawl.options.external === false) return;
  // A link on the scanned site must not trigger requests to the local network (router, localhost).
  // Scanning a local site is fine.
  if (isPrivateTarget(url, crawl.startUrl || url)) {
    if (!crawl.privateLogged) {
      crawl.privateLogged = true;
      sendLog('Links to private network addresses (localhost, 192.168.x.x, 10.x.x.x) were skipped and not requested.', 'info');
    }
    return;
  }
  if (crawl.stats.totalUrls >= crawl.cap) {
    if (crawl.notQueued.size < MAX_NOT_QUEUED) crawl.notQueued.add(url);
    if (!crawl.capLogged) {
      crawl.capLogged = true;
      sendLog(`Max URL limit reached (${crawl.cap}). Remaining links were not queued.`, 'warning');
    }
    return;
  }

  crawl.visited.add(url);
  crawl.stats.totalUrls++;
  crawl.sources[url] = [];
  addSource(url, source);
  crawl.queue.push({
    url,
    foundOn: source?.page || null,
    kind,
    ...(isStart && { start: true }),
  });
}

function processQueue() {
  if (crawl.status !== 'running') return;

  if (crawl.queue.length === 0 && crawl.inFlight.size === 0) {
    finishCrawl('completed');
    return;
  }

  while (crawl.inFlight.size < crawl.options.maxConcurrency && crawl.queue.length > 0) {
    const item = crawl.queue.shift();
    const id = crawl.id;
    crawl.inFlight.set(item.url, item);
    checkUrl(item, id, crawlAbort.signal)
      .catch((err) => sendLog(`Error checking ${item.url}: ${err.message}`, 'error'))
      .finally(() => {
        if (id !== crawl.id) return; // stopped or replaced: drop late work
        crawl.inFlight.delete(item.url);
        persistCrawl();
        processQueue();
      });
  }
}

// External links get a cheap HEAD first; servers that refuse HEAD get a GET. Internal URLs are always GET.
// redirect: 'manual' only yields opaque redirects (status 0, no Location) even with host access, so
// redirects are followed and every hop is read from webRequest; `seen.entry` holds the last attempt's trace.
async function fetchForCheck(item, timeout, scanSignal, seen) {
  const tracked = async (method) => {
    const trace = traceRequest(item.url, { cookies: method === 'GET' && item.kind === 'internal' });
    seen.entry = trace.entry;
    try {
      return await fetch(item.url, {
        method,
        redirect: 'follow',
        credentials: 'omit',
        cache: 'no-store',
        signal: AbortSignal.any([scanSignal, AbortSignal.timeout(timeout)]),
      });
    } finally {
      await trace.settle();
    }
  };
  if (item.kind === 'external') {
    try {
      const head = await tracked('HEAD');
      if (head.status < 400 || head.status === 429) return head;
    } catch (error) {
      if (error.name === 'TimeoutError' || scanSignal.aborted) throw error;
    }
  }
  return tracked('GET');
}

async function checkUrl(item, id, scanSignal) {
  // `delay` spaces requests across all concurrent workers, not per worker.
  const now = Date.now();
  const at = Math.max(now, nextRequestAt);
  nextRequestAt = at + crawl.options.delay;
  if (at > now) await sleep(at - now);
  if (id !== crawl.id) return;
  if (crawl.status === 'paused') {
    crawl.queue.unshift(item);
    return;
  }

  const { timeout } = crawl.options;
  const startTime = Date.now();
  const result = {
    url: item.url,
    referer: item.foundOn || 'User Input',
    foundOn: item.foundOn,
    kind: item.kind,
    statusCode: 0,
    statusText: '',
    responseTime: 0,
    contentType: '',
    redirectDestination: null,
    finalStatus: 0,
    chain: [],
    error: null,
  };
  const stats = crawl.stats;
  const seen = {};

  try {
    const response = await fetchForCheck(item, timeout, scanSignal, seen);
    if (id !== crawl.id) return;
    const status = response.status;
    result.responseTime = Date.now() - startTime;
    result.statusCode = status;
    result.finalStatus = status;
    result.statusText = response.statusText || STATUS_TEXT[status] || '';
    result.contentType = response.headers.get('content-type') || '';

    // Rate limited: back off every worker and retry this URL once.
    if ((status === 429 || (status === 503 && response.headers.has('retry-after'))) && !item.retried) {
      response.body?.cancel().catch(() => {});
      const retryAfter = Number(response.headers.get('retry-after'));
      const wait = Math.min(60000, Math.max(2000, retryAfter > 0 ? retryAfter * 1000 : 5000));
      nextRequestAt = Math.max(nextRequestAt, Date.now() + wait);
      crawl.queue.push({ ...item, retried: true });
      sendLog(`[${status}] Rate limited, retrying in ${Math.round(wait / 1000)}s: ${item.url}`, 'warning');
      return;
    }

    const pageUrl = response.url || item.url;
    const hops = seen.entry?.hops || [];
    if (response.redirected) {
      result.redirectDestination = pageUrl;
      if (hops.length) {
        result.chain = [...hops, { status, url: pageUrl }];
        result.statusCode = hops[0].status;
        result.statusText = STATUS_TEXT[hops[0].status] || '';
      } else {
        result.chain = [{ status: null, url: item.url }, { status, url: pageUrl }];
        result.chainUnknown = true;
      }
      stats.redirects++;
      sendLog(`Redirect: ${item.url} -> ${pageUrl}`, 'warning');
      // The start URL moved (http -> https, new domain): follow the site there.
      if (item.start) crawl.siteKey = siteKeyOf(new URL(pageUrl).host);
      crawl.visited.add(pageUrl.split('#')[0]); // already checked through this redirect
    } else {
      result.chain = [{ status, url: item.url }];
    }

    const isCrawlablePage = response.ok
      && item.kind === 'internal'
      && siteKeyOf(new URL(pageUrl).host) === crawl.siteKey
      && result.contentType.includes('text/html')
      && !(Number(response.headers.get('content-length')) > MAX_HTML_BYTES);
    const followLinks = crawl.options.source !== 'list';
    const checkSecurity = crawl.siteSec && crawl.siteSec.pagesChecked < SITE_SECURITY_PAGE_CAP;
    if (isCrawlablePage && (followLinks || checkSecurity)) {
      const { text: html } = await readText(response, MAX_HTML_BYTES).then((r) => (r.over ? { text: '' } : r), () => ({ text: '' }));
      if (id !== crawl.id) return;
      if (followLinks) {
        const { links, base } = extractLinks(html, pageUrl);
        for (const link of links) enqueue(link.value, base, { page: pageUrl, text: link.text, tag: link.tag });
      }
      if (checkSecurity && crawl.siteSec.pagesChecked < SITE_SECURITY_PAGE_CAP) {
        try {
          addPageFindings(crawl.siteSec, pageUrl, pageSecurityFindings(pageUrl, response.headers, seen.entry?.cookies, html));
        } catch (err) {
          sendLog(`Site security check failed on ${pageUrl}: ${err.message}`, 'warning');
        }
      }
    } else {
      response.body?.cancel().catch(() => {});
    }

    if (response.ok) {
      stats.successes++;
      sendLog(`[${status}] ${item.url}`, 'success');
    } else if (status === 404) {
      stats.error404++;
      sendLog(`[404] Not Found: ${item.url}`, 'error');
    } else if (status >= 400 && status < 500) {
      stats.error4xx++;
      sendLog(`[${status}] ${response.statusText || STATUS_TEXT[status] || 'Client Error'}: ${item.url}`, 'error');
    } else if (status >= 500) {
      stats.error500++;
      sendLog(`[${status}] Server Error: ${item.url}`, 'error');
    } else {
      sendLog(`[${status}] ${item.url}`, 'info');
    }
  } catch (error) {
    if (id !== crawl.id) return;
    // No HTTP response at all: status 0, never a made-up 500.
    const timedOut = error.name === 'TimeoutError';
    const hops = seen.entry?.hops || [];
    const tooManyRedirects = !timedOut && hops.length >= 10;
    result.responseTime = Date.now() - startTime;
    result.chain = hops;
    if (hops.length) stats.redirects++; // counted like every row whose chain has more than one entry
    result.statusText = timedOut ? 'Timeout' : tooManyRedirects ? 'Too many redirects' : 'Network error';
    result.error = timedOut ? `No response within ${timeout} ms`
      : tooManyRedirects ? 'Redirect loop or too many redirects' : (error.message || 'Network error');
    stats.networkErrors++;
    sendLog(`[${result.statusText}] ${item.url}: ${result.error}`, 'error');
  }

  stats.scannedUrls++;
  crawl.results.push(result);
  emitResult(result);
  emitStats();
}

// ─────────────────────────────────────────────────────────────────────────────
// Security scanner: passive checks only
// ─────────────────────────────────────────────────────────────────────────────

const bareHost = (url) => {
  try { return new URL(url).hostname.replace(/^www\./i, '').toLowerCase(); } catch { return ''; }
};

// The Network Inspector records one site: its own requests, requests its pages start and requests of its tab.
function recordRequest(details) {
  if (!isNetworkLoggingEnabled || !networkTargetHost || !/^https?:/.test(details.url)) return;
  const target = networkTargetHost.replace(/^www\./i, '').toLowerCase();
  const belongs = (url) => { const host = bareHost(url); return host === target || host.endsWith('.' + target); };
  const inTargetTab = networkTargetTabId && details.tabId === networkTargetTabId;
  if (!belongs(details.url) && !belongs(details.initiator) && !inTargetTab) return;

  const logItem = {
    id: `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
    url: details.url,
    method: details.method,
    statusCode: details.error ? 'ERR' : details.statusCode,
    error: details.error,
    type: details.type,
    timeStamp: details.timeStamp,
    responseHeaders: details.responseHeaders || [],
    fromCache: details.fromCache || false,
    ip: details.ip || '',
  };
  networkLogs.unshift(logItem);
  if (networkLogs.length > MAX_NETWORK_LOGS) networkLogs.pop();
  emitSecurityEvent('network_request', logItem);
}

if (chrome?.webRequest) {
  const filter = { urls: ['<all_urls>'] };
  chrome.webRequest.onCompleted.addListener(recordRequest, filter, ['responseHeaders']);
  chrome.webRequest.onErrorOccurred.addListener(recordRequest, filter);
}

// ── Security Scanner State ──────────────────────────────────────────────────
const PAGE_FETCH_TIMEOUT_MS = 15000;
const STEP_TIMEOUT_MS = 30000;
const MAX_SCRIPT_FILES = 8;
const MAX_SCRIPT_BYTES = 2 * 1024 * 1024;

const emptySecStats = () => ({
  urlsAnalyzed: 0,
  paramsFound: 0,
  formsFound: 0,
  headersChecked: 0,
  cookiesChecked: 0,
  mixedContent: 0,
  findingsCount: 0,
});

let secScanId = 0; // bumped by every start and stop; an older scan stops at its next check
let secIsRunning = false;
let secFindings = [];
let secStats = emptySecStats();
let secDiff = null; // rescan diff of the last completed scan (historyDb.diffWithPrevious)

// The last report is mirrored to chrome.storage.session like the link scan, so an idle worker kill keeps it.
const SEC_STATE_KEY = 'securityState';
const secReady = chrome.storage.session.get([SEC_STATE_KEY]).then((res) => {
  const saved = res[SEC_STATE_KEY];
  if (saved) ({ findings: secFindings, stats: secStats, diff: secDiff } = saved);
}).catch(() => {});

// Over quota: drop the stored copy rather than restore an older report later.
function persistSecurity() {
  chrome.storage.session.set({ [SEC_STATE_KEY]: { findings: secFindings, stats: secStats, diff: secDiff } })
    .catch(() => chrome.storage.session.remove(SEC_STATE_KEY));
}

// ── Emit Helpers ──────────────────────────────────────────────────────────────
function emitSecurityEvent(event, data) {
  chrome.runtime.sendMessage({ event, data }).catch(() => {});
}

function emitSecurityFinding(finding) {
  secFindings.push(finding);
  secStats.findingsCount = secFindings.length;
  emitSecurityEvent('security_finding', { finding });
  emitSecurityEvent('security_finding_added', finding);
  emitSecurityStats();
}

function emitSecurityLog(message, type = 'info') {
  emitSecurityEvent('security_log', {
    message,
    type,
    timestamp: new Date().toISOString(),
  });
}

function emitSecurityStats() {
  emitSecurityEvent('security_stats', { stats: secStats });
}

async function finishSecurityScan(status, pageUrl) {
  const id = secScanId;
  secIsRunning = false;
  const summary = summarizeFindings(secFindings);
  const findings = sortFindings(secFindings);

  if (status === 'completed') {
    const saved = await saveScanToHistory(pageUrl, secStats, summary, secFindings);
    const diff = await diffWithPrevious(saved).catch(() => null);
    if (id !== secScanId) return; // a new scan started while history was written
    secDiff = diff;
  }
  persistSecurity();

  emitSecurityLog(
    status === 'completed'
      ? `Security scan complete. ${secFindings.length} findings. No exploits performed.`
      : `Security scan ${status}.`,
    status === 'completed' ? 'success' : 'warning'
  );

  const payload = { status, stats: secStats, summary, findings, diff: secDiff };
  emitSecurityEvent('security_scan_completed', payload);
  emitSecurityEvent('security_scan_finished', payload);
}

function rejectSecurityStart(error) {
  if (!secIsRunning) {
    emitSecurityEvent('security_scan_finished', {
      status: 'error',
      error,
      stats: secStats,
      summary: summarizeFindings(secFindings),
    });
  }
  return { ok: false, error };
}

// Injects the collector into the tab on demand; the script's last expression is the DOM summary.
async function requestDomData(tabId) {
  const injection = chrome.scripting.executeScript({ target: { tabId }, files: ['content_security.js'] });
  const [frame] = (await withTimeout(injection, 5000, null)) || [];
  if (!frame?.result) throw new Error('The page did not return DOM data');
  return frame.result;
}

// Reads a few same-origin script files (size capped) so endpoint mining sees more than inline code.
async function fetchSameOriginScripts(scriptUrls, origins) {
  const urls = [...new Set(scriptUrls)].filter((src) => {
    try {
      return origins.has(new URL(src).origin);
    } catch {
      return false;
    }
  }).slice(0, MAX_SCRIPT_FILES);

  const bodies = await Promise.all(urls.map(async (src) => {
    try {
      const res = await fetch(src, { credentials: 'omit', signal: AbortSignal.timeout(8000) });
      if (!res.ok || Number(res.headers.get('content-length')) > MAX_SCRIPT_BYTES) {
        res.body?.cancel().catch(() => {});
        return '';
      }
      return (await readText(res, MAX_SCRIPT_BYTES)).text;
    } catch {
      return '';
    }
  }));
  return bodies.filter(Boolean);
}

function extractScriptSrcs(html, baseUrl) {
  const srcs = [];
  for (const m of html.matchAll(/<script\b[^<>]*\ssrc\s*=\s*["']([^"']+)["']/gi)) {
    try {
      srcs.push(new URL(m[1], baseUrl).href);
    } catch { /* invalid URL */ }
  }
  return srcs;
}

// ── Main Security Scan Orchestrator ──────────────────────────────────────────
async function startSecurityScan(tabId, rawUrl) {
  const pageUrl = normalizeTargetUrl(rawUrl);
  if (!pageUrl) {
    emitSecurityLog(`Cannot scan: invalid or missing URL "${rawUrl || ''}". Please enter a valid website URL.`, 'error');
    return rejectSecurityStart('invalid_url');
  }
  if (!(await hasHostAccess())) return rejectSecurityStart('permission_denied');
  await settingsReady;
  await networkStateReady;

  const id = ++secScanId; // a scan that is still running is superseded
  secIsRunning = true;
  secFindings = [];
  secStats = emptySecStats();
  secDiff = null;
  persistSecurity(); // the previous report is replaced from here on
  if (!isNetworkLoggingEnabled) { // a running Network Inspector keeps watching the site the user chose
    networkTargetHost = new URL(pageUrl).hostname;
    networkTargetTabId = null;
  }

  emitSecurityEvent('security_scan_started', {});
  runSecurityScan(id, tabId, pageUrl).catch((err) => {
    if (id !== secScanId) return;
    emitSecurityLog(`Security scan error: ${err.message}`, 'error');
    finishSecurityScan('error', pageUrl);
  });
  return { ok: true };
}

async function runSecurityScan(id, tabId, pageUrl) {
  const live = () => id === secScanId;
  const log = (message, type = 'info') => {
    if (live()) emitSecurityLog(message, type);
  };
  const add = (findings) => {
    if (live()) for (const f of findings) emitSecurityFinding(f);
  };

  log('Security scan initializing...');
  log(`Target: ${pageUrl}`);
  const pageOrigin = new URL(pageUrl).origin;

  // ── Step 2: fetch the page: headers, cookies and HTML ──────────────────
  log(`Fetching page for header and content analysis: ${pageUrl}`);

  let responseHeaders = null;
  let htmlContent = '';
  let finalUrl = pageUrl;
  let fetched = false;
  // fetch() never exposes Set-Cookie; webRequest ('extraHeaders') does, see scan/requestTrace.js.
  const cookieCapture = traceRequest(pageUrl, { cookies: true });

  try {
    const response = await fetch(pageUrl, {
      method: 'GET',
      credentials: 'omit', // send no cookies
      redirect: 'follow',
      cache: 'no-store',
      signal: AbortSignal.timeout(PAGE_FETCH_TIMEOUT_MS),
    });
    responseHeaders = response.headers;
    finalUrl = response.url || pageUrl;
    if (response.headers.get('content-type')?.includes('text/html')) {
      htmlContent = (await readText(response, MAX_HTML_BYTES)).text;
    } else {
      response.body?.cancel().catch(() => {});
    }
    fetched = true;
  } catch (fetchErr) {
    log(`Could not fetch page: ${fetchErr.message}. Header analysis skipped.`, 'warning');
    add([createFinding({
      category: 'configuration',
      title: 'Page Could Not Be Fetched for Analysis',
      severity: 'info',
      confidence: 'high',
      url: pageUrl,
      evidence: `Fetch error: ${fetchErr.message}`,
      recommendation: 'Manually inspect security headers using browser DevTools → Network tab.',
    })]);
  } finally {
    await cookieCapture.settle();
  }
  if (!live()) return;
  // ── HTTPS: judged on where the page ends up (http:// that redirects to https:// is fine) ──
  add(checkHttps(pageUrl, finalUrl));
  const isHttps = finalUrl.startsWith('https://');
  if (fetched) {
    secStats.urlsAnalyzed++;
    emitSecurityStats();
  }
  const setCookieValues = cookieCapture.entry.cookies;
  const allowedOrigins = new Set([pageOrigin, new URL(finalUrl).origin]);

  // ── Step 3: Security Headers Analizi ────────────────────────────────────
  log('Analyzing security headers...');
  add(analyzeSecurityHeaders(responseHeaders, pageUrl));
  secStats.headersChecked = 6;

  // Deep CSP Evaluation
  const cspVal = responseHeaders?.get('content-security-policy');
  if (cspVal) add(evaluateCspDeep(cspVal, pageUrl));

  // ── Step 3b: Information Disclosure (Response Headers) ──────────────────
  log('Checking for server information disclosure...');
  add(detectHeaderDisclosure(responseHeaders, pageUrl));

  // ── Step 3c: CORS Policy ─────────────────────────────────────────────────
  log('Analyzing CORS policy...');
  add(analyzeCors(responseHeaders, pageUrl));

  // ── Step 4: Cookie Analizi ───────────────────────────────────────────────
  log('Analyzing cookie security flags...');
  if (setCookieValues.length > 0) {
    secStats.cookiesChecked = setCookieValues.length;
    add(analyzeCookies(setCookieValues, pageUrl, isHttps));
  } else {
    log('The page response set no cookies.', 'info');
  }

  // ── Step 4b: WAF Fingerprinting ──────────────────────────────────────────
  if (securitySettings.enableWaf) {
    log('Fingerprinting for Web Application Firewalls (WAF)...');
    add(detectWaf(responseHeaders, setCookieValues, pageUrl));
  }

  // ── Step 5: Mixed Content Analizi ───────────────────────────────────────
  if (htmlContent && isHttps) {
    log('Checking for mixed content...');
    const { findings: mcFindings, summary: mcSummary } = detectMixedContent(htmlContent, pageUrl);
    secStats.mixedContent = mcSummary.total;
    add(mcFindings);
  }

  // ── Step 5e: Tech Stack Fingerprinting ──────────────────────────────────
  if (securitySettings.enableTechStack) {
    log('Analyzing technology stack...');
    add(detectTechStack(htmlContent, responseHeaders, pageUrl));
  }

  // ── Step 5f: Secrets Leakage Detection ──────────────────────────────────
  if (htmlContent && securitySettings.enableSecrets) {
    log('Scanning for leaked secrets and API keys...');
    add(detectSecrets(htmlContent, pageUrl));
  }

  // ── Step 5g: Error Trace Leakage Detection ──────────────────────────────
  if (htmlContent && securitySettings.enableErrorTrace) {
    log('Scanning for sensitive error traces and stack leaks...');
    add(detectErrorTraces(htmlContent, pageUrl));
  }

  // ── Step 5b: Subresource Integrity (SRI) ────────────────────────────────
  if (htmlContent) {
    log('Checking Subresource Integrity (SRI)...');
    add(detectMissingSri(htmlContent, pageUrl, pageOrigin));

    // ── Step 5c: Reverse Tabnapping ─────────────────────────────────────
    log('Checking for reverse tabnapping vulnerabilities...');
    add(detectTabnapping(htmlContent, pageUrl, pageOrigin));

    // ── Step 5d: Information Disclosure (Meta Tags + DNS Prefetch) ────────
    log('Analyzing meta tags and DNS prefetch for information disclosure...');
    add([...detectMetaDisclosure(htmlContent, pageUrl), ...detectDnsPrefetchLeakage(htmlContent, pageUrl)]);
  }

  // ── Step 6: DOM analysis, only from a tab that shows the target site ────
  let domData = null;
  const tabUrl = await getTabUrl(tabId);
  if (!live()) return;
  if (tabUrl && allowedOrigins.has(tabUrl.origin)) {
    networkTargetTabId = tabId;
    log('Requesting DOM analysis from page...');
    try {
      domData = await requestDomData(tabId);
    } catch (domErr) {
      log(`DOM analysis unavailable: ${domErr.message}`, 'warning');
    }
    if (!live()) return;
    if (domData && !allowedOrigins.has(domData.origin)) {
      domData = null;
      log('DOM analysis skipped: the tab moved to another site during the scan.', 'warning');
    }
  } else {
    log('DOM checks skipped: open the target page in the active tab to include forms, scripts and storage. Running network checks only.', 'info');
  }

  if (domData) {
    const {
      params = [], forms = [], inlineScripts = [],
      scriptSrcs = [], pageHtml = '', allLinks = [],
      clientStorage = {},
      isHttps: domIsHttps = isHttps,
    } = domData;

    secStats.paramsFound = params.length;
    secStats.formsFound = forms.length;
    emitSecurityStats();

    log(`DOM analysis: ${params.length} params, ${forms.length} forms, ${scriptSrcs.length} scripts, ${allLinks.length} links.`);

    // ── Step 7: Sensitive Resource Detection ──────────────────────────────
    log('Scanning for sensitive resources...');
    add(detectSensitiveResources(allLinks, pageUrl, pageOrigin));

    // ── Step 7a: Subdomain Takeover / Broken Link Hijacking ────────────────
    log('Scanning external scripts for Subdomain Takeover risks...');
    const takeoverFindings = await withTimeout(detectBrokenLinkHijacking(scriptSrcs, pageUrl), STEP_TIMEOUT_MS, []);
    if (!live()) return;
    add(takeoverFindings);

    // ── Step 7b: JavaScript Library Vulnerability Detection ───────────────
    log('Detecting JavaScript library vulnerabilities...');
    add(detectVulnerableLibraries(scriptSrcs, inlineScripts, pageUrl));

    // ── Step 7e: DOM-XSS Sink Detection ───────────────────────────────────
    if (securitySettings.enableDomXss) {
      log('Analyzing inline scripts for dangerous sinks (DOM-XSS)...');
      add(detectDomXssSinks(inlineScripts, pageUrl));
    }

    // ── Step 7c: Open Redirect Detection ──────────────────────────────────
    log('Checking for open redirect parameters...');
    add([...detectOpenRedirect(params, pageUrl), ...detectOpenRedirectInForms(forms, pageUrl)]);

    // ── Step 7d: Enhanced Form Security Analysis ──────────────────────────
    log('Analyzing form security (CSRF, autocomplete, mixed forms)...');
    add(analyzeFormSecurity(forms, pageUrl, domIsHttps));

    // ── Step 8: Passive SQLi Risk Detection ───────────────────────────────
    log('Identifying potential SQL injection input points...');
    add([...detectSqliRiskFromParams(params, pageUrl), ...detectSqliRiskFromForms(forms, pageUrl)]);

    // ── Step 9: Passive XSS Risk Detection ────────────────────────────────
    log('Identifying potential XSS risk points...');
    add([...detectXssRiskFromScripts(inlineScripts, pageUrl), ...detectXssRiskFromParams(params, pageUrl)]);

    // ── Step 9d: Exposed Source Maps (.map) Detection ────────────────────
    log('Checking for exposed production source maps (.map)...');
    const sourceMapFindings = await withTimeout(detectExposedSourceMaps(scriptSrcs, pageUrl), STEP_TIMEOUT_MS, []);
    if (!live()) return;
    add(sourceMapFindings);

    // ── Step 9e: Client Storage & Token Leak Audit ───────────────────────
    log('Auditing Web Storage (localStorage/sessionStorage) for tokens...');
    add(analyzeClientStorage(clientStorage, pageUrl));

    // ── Step 9f: PostMessage Origin Security Audit ───────────────────────
    log('Analyzing postMessage handlers for origin validation...');
    add(analyzePostMessageSecurity([...inlineScripts, htmlContent], pageUrl));

    // ── Step 9g: Supply Chain & Third-Party Trackers ─────────────────────
    log('Mapping third-party script supply chain & trackers...');
    add(analyzeSupplyChainTrackers(scriptSrcs, pageUrl));

    // ── Step 9b: SRI from DOM HTML (if not from fetch) ────────────────────
    if (!htmlContent && pageHtml) {
      add(detectMissingSri(pageHtml, pageUrl, pageOrigin));
      add(detectTabnapping(pageHtml, pageUrl, pageOrigin));
    }
  }

  // ── Step 9c: JS Endpoint Mining (inline scripts, page HTML, same-origin script files) ──
  log('Mining inline scripts and same-origin JavaScript files for API endpoints and routes...');
  const scriptUrls = domData ? domData.scriptSrcs || [] : extractScriptSrcs(htmlContent, finalUrl);
  const scriptBodies = await withTimeout(fetchSameOriginScripts(scriptUrls.filter((src) => !isPrivateTarget(src, pageUrl)), allowedOrigins), STEP_TIMEOUT_MS, []);
  if (!live()) return;
  add(mineEndpointsFromScripts([...(domData?.inlineScripts || []), htmlContent, domData?.pageHtml || '', ...scriptBodies], pageUrl));

  // ── Step 10: HTML fallback link analysis ──────────────────────────────
  if (htmlContent && !domData) {
    log('Running HTML-based link analysis (DOM unavailable)...');
    const links = extractLinksFromHtmlForSecurity(htmlContent, pageUrl);
    add(detectSensitiveResources(links, pageUrl, pageOrigin));
  }

  // ── Step 11: robots.txt Analizi ───────────────────────────────────────
  log('Fetching and analyzing robots.txt...');
  const robotsFindings = await withTimeout(analyzeRobotsTxt(pageUrl), STEP_TIMEOUT_MS, []);
  if (!live()) return;
  add(robotsFindings);

  // ── Step 12: security.txt ─────────────────────────────────────────────
  log('Checking for security.txt (RFC 9116)...');
  const secTxtFindings = await withTimeout(checkSecurityTxt(pageUrl), STEP_TIMEOUT_MS, []);
  if (!live()) return;
  add(secTxtFindings);

  // ── Step 13: HTTP to HTTPS redirect ───────────────────────────────────
  log('Checking HTTP to HTTPS redirect configuration...');
  const redirectFindings = await withTimeout(checkHttpToHttpsRedirect(pageUrl), STEP_TIMEOUT_MS, []);
  if (!live()) return;
  add(redirectFindings);

  // ── Step 14: email records of the domain (SPF, MX, DMARC) ──────────────
  log('Analyzing DNS records for Email Security (SPF & DMARC)...');
  const dnsEmailFindings = await withTimeout(analyzeDnsEmailSecurity(pageUrl), STEP_TIMEOUT_MS, []);
  if (!live()) return;
  add(dnsEmailFindings);

  finishSecurityScan('completed', pageUrl);
}

/**
 * Link list for the security checks. Separate from extractLinks of the link crawler: it queues nothing.
 */
function extractLinksFromHtmlForSecurity(html, sourceUrl) {
  const links = new Set();
  const linkRegex = /(?:href|src|action)=["']([^"']+)["']/gi;
  let match;
  while ((match = linkRegex.exec(html)) !== null) {
    const raw = match[1];
    if (raw.startsWith('mailto:') || raw.startsWith('javascript:') || raw.startsWith('data:')) continue;
    try {
      const resolved = new URL(raw, sourceUrl).href;
      links.add(resolved);
    } catch { /* invalid URL */ }
  }
  return Array.from(links);
}
