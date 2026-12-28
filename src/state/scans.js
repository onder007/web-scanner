// Hooks over the background scan engine (message and event shapes: src/background.js).
// App creates each hook once and shares the result through useApp(); screens never talk to chrome directly.
//
// Every start/toggle function asks for host access first, synchronously, so call it straight from onClick.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { send, onEvent, requestHostAccess, sessionGet, sessionSet, onStorage } from './chrome.js';
import { checkTarget, tabIdFor } from './target.js';
import { getFindingCopy } from '../utils/findingCopy.js';
import { pickPlatform } from '../security/fixSnippetsEngine.js';
import { summarizeFindings } from '../security/findingsModel.js';

const LINK_META = 'ui_link_meta';
const SEC_META = 'ui_security_meta';
const EMPTY_STATS = { totalUrls: 0, scannedUrls: 0, successes: 0, redirects: 0, error404: 0, error4xx: 0, error500: 0, networkErrors: 0 };
const EMPTY_SUMMARY = { critical: 0, high: 0, medium: 0, low: 0, info: 0, issues: 0, notes: 0, passed: 0, total: 0 };
const errKey = (code) => (code ? `err.${code}` : 'err.start_failed');

// Link rows: same classification in counts, filters and rows.
export const isBroken = (r) => r.statusCode === 0 || r.finalStatus >= 400;
export const isRedirect = (r) => (r.chain?.length || 0) > 1;
export const isLoop = (r) => r.statusText === 'Too many redirects';

/** meta: { url, host, startedAt, finishedAt } of the last scan, shared by popup, panel and tab. */
function useMeta(key) {
  const [meta, setMetaState] = useState(null);
  useEffect(() => {
    sessionGet(key).then((m) => m && setMetaState(m));
    return onStorage('session', key, (m) => setMetaState(m || null));
  }, [key]);
  const setMeta = useCallback((patch) => setMetaState((m) => {
    const next = { ...(m || {}), ...patch };
    sessionSet(key, next);
    return next;
  }), [key]);
  return [meta, setMeta];
}

/**
 * Link scan (crawl, sitemap or URL list).
 * @returns {{
 *   status: 'idle'|'running'|'paused'|'stopped'|'completed'|'error', stats, results: Row[],
 *   notQueued: number, source: 'crawl'|'sitemap'|'list', siteSecurity: null|{pagesChecked, findings},
 *   diff, logs: {message,type,timestamp}[], error: string (i18n key or ''), meta,
 *   start(url, options): Promise<boolean>, pause(), resume(), stop(), clearError(), refresh()
 * }}
 */
export function useLinkScan(lang) {
  const [s, setS] = useState({
    status: 'idle', stats: EMPTY_STATS, results: [], notQueued: 0,
    source: 'crawl', siteSecurity: null, diff: null,
  });
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState('');
  const [meta, setMeta] = useMeta(LINK_META);
  const pending = useRef([]);
  const flushTimer = useRef(0);

  const refresh = useCallback(() => send('get_state').then((r) => {
    if (!r || r.ok === false) return;
    pending.current = [];
    setS({
      status: r.status || 'idle', stats: { ...EMPTY_STATS, ...r.stats }, results: r.results || [],
      notQueued: r.notQueued || 0, source: r.source || 'crawl',
      siteSecurity: r.siteSecurity ?? null, diff: r.diff ?? null,
    });
  }), []);

  useEffect(() => {
    refresh();
    // Results are batched every 150 ms so a large crawl doesn't re-render per row
    const flush = () => {
      flushTimer.current = 0;
      const rows = pending.current;
      pending.current = [];
      if (rows.length) setS((p) => ({ ...p, results: p.results.concat(rows) }));
    };
    const off = onEvent((event, data) => {
      if (event === 'scan_started') {
        pending.current = [];
        setLogs([]);
        setError('');
        setS((p) => ({ ...p, status: 'running', stats: EMPTY_STATS, results: [], notQueued: 0, siteSecurity: null, diff: null }));
      } else if (event === 'stats') {
        setS((p) => ({ ...p, stats: { ...p.stats, ...data } }));
      } else if (event === 'log') {
        setLogs((p) => [...p, data].slice(-200));
      } else if (event === 'result') {
        pending.current.push(data);
        if (!flushTimer.current) flushTimer.current = setTimeout(flush, 150);
      } else if (event === 'scan_finished') {
        if (data?.status === 'error') setError(errKey(data.error));
        setS((p) => ({ ...p, status: data?.status || 'completed' }));
        setMeta({ finishedAt: new Date().toISOString() });
        // sources keep growing after a result event: read the final state once
        refresh();
      }
    });
    return () => { off(); clearTimeout(flushTimer.current); };
  }, [refresh, setMeta]);

  const start = useCallback((rawUrl, options = {}) => {
    const target = checkTarget(rawUrl);
    if (target.error) { setError(errKey(target.error)); return Promise.resolve(false); }
    const access = requestHostAccess(); // before any await: keeps the user gesture
    setError('');
    return access.then(async (granted) => {
      if (!granted) { setError(errKey('permission_denied')); return false; }
      setMeta({ url: target.url, host: target.host, startedAt: new Date().toISOString(), finishedAt: null, external: options.external !== false });
      setS((p) => ({ ...p, status: 'running' }));
      const res = await send('start_scan', { url: target.url, options, lang });
      if (res?.ok === false) {
        setError(errKey(res.error));
        refresh();
        return false;
      }
      return true;
    });
  }, [lang, refresh, setMeta]);

  const pause = useCallback(() => { send('pause_scan'); setS((p) => ({ ...p, status: 'paused' })); }, []);
  const resume = useCallback(() => { send('resume_scan'); setS((p) => ({ ...p, status: 'running' })); }, []);
  const stop = useCallback(() => { send('stop_scan').then(refresh); setS((p) => ({ ...p, status: 'stopped' })); }, [refresh]);
  const clearError = useCallback(() => setError(''), []);

  return { ...s, logs, error, meta, start, pause, resume, stop, clearError, refresh };
}

// The engine finishes 'completed' even when the page never answered: only the fetch note, nothing analyzed.
// That is a failed scan (err.timeout on the target bar), not an N/A report.
const unreachable = (findings, stats) => !stats?.urlsAnalyzed && findings.some((f) => f.title === 'Page Could Not Be Fetched for Analysis');

/**
 * Single-page security scan.
 * findings: every finding with `copy: { title, why, impact }` (plain language in the UI language).
 * platform: pickPlatform() result { platform, reason:{en,tr} } (the server detected from the tech stack).
 * diff: rescan comparison, null without an earlier scan.
 * @returns {{ status: 'idle'|'running'|'completed'|'cancelled'|'error', findings, summary, stats, diff, platform,
 *   logs, error, meta, hasReport: boolean, start(url): Promise<boolean>, stop(), clearError() }}
 */
export function useSecurityScan(lang) {
  const [s, setS] = useState({ status: 'idle', findings: [], stats: {}, summary: EMPTY_SUMMARY, diff: null });
  const [logs, setLogs] = useState([]);
  const [error, setError] = useState('');
  const [meta, setMeta] = useMeta(SEC_META);

  useEffect(() => {
    send('get_security_state').then((r) => {
      if (!r || r.ok === false) return;
      setS({
        status: r.isRunning ? 'running' : r.findings?.length ? 'completed' : 'idle',
        findings: r.findings || [], stats: r.stats || {}, summary: r.summary || EMPTY_SUMMARY, diff: r.diff ?? null,
      });
      if (!r.isRunning && unreachable(r.findings || [], r.stats)) setError('err.timeout');
    });
    return onEvent((event, data) => {
      if (event === 'security_scan_started') {
        setLogs([]);
        setError('');
        setS({ status: 'running', findings: [], stats: {}, summary: EMPTY_SUMMARY, diff: null });
      } else if (event === 'security_log') {
        setLogs((p) => [...p, data].slice(-300));
      } else if (event === 'security_finding') {
        const f = data?.finding;
        if (f?.id) setS((p) => (p.findings.some((x) => x.id === f.id) ? p : { ...p, findings: [...p.findings, f] }));
      } else if (event === 'security_stats') {
        setS((p) => ({ ...p, stats: data?.stats || p.stats }));
      } else if (event === 'security_scan_finished') {
        if (data?.status === 'error') setError(errKey(data.error));
        else if (data?.status === 'completed' && unreachable(data.findings || [], data.stats)) setError('err.timeout');
        setS((p) => ({
          ...p, status: data?.status || 'completed', stats: data?.stats || p.stats,
          summary: data?.summary || p.summary, findings: data?.findings || p.findings, diff: data?.diff ?? p.diff,
        }));
        if (data?.status === 'completed') setMeta({ finishedAt: new Date().toISOString() });
      }
    });
  }, [setMeta]);

  const start = useCallback((rawUrl) => {
    const target = checkTarget(rawUrl);
    if (target.error) { setError(errKey(target.error)); return Promise.resolve(false); }
    const access = requestHostAccess(); // before any await: keeps the user gesture
    setError('');
    return access.then(async (granted) => {
      if (!granted) { setError(errKey('permission_denied')); return false; }
      setMeta({ url: target.url, host: target.host, startedAt: new Date().toISOString(), finishedAt: null });
      setS((p) => ({ ...p, status: 'running' }));
      const tabId = await tabIdFor(target.url);
      const res = await send('start_security_scan', { url: target.url, tabId, lang });
      if (res?.ok === false) {
        setError(errKey(res.error));
        setS((p) => ({ ...p, status: p.findings.length ? 'completed' : 'idle' }));
        return false;
      }
      return true;
    });
  }, [lang, setMeta]);

  const stop = useCallback(() => { send('stop_security_scan'); setS((p) => ({ ...p, status: 'cancelled' })); }, []);
  const clearError = useCallback(() => setError(''), []);

  const view = useMemo(() => ({
    findings: s.findings.map((f) => ({ ...f, copy: getFindingCopy(f, lang) })),
    platform: pickPlatform(s.findings),
    summary: s.findings.length ? summarizeFindings(s.findings) : s.summary,
  }), [s.findings, s.summary, lang]);

  return {
    status: s.status, stats: s.stats, diff: s.diff, ...view,
    hasReport: s.status !== 'running' && s.findings.length > 0 && !unreachable(s.findings, s.stats),
    logs, error, meta, start, stop, clearError,
  };
}

/**
 * Network Inspector. Turning it on asks for host access in the click.
 * @returns {{ logs: object[], enabled: boolean, targetHost: string, error: string, toggle(targetUrl), clear() }}
 */
export function useNetwork() {
  const [logs, setLogs] = useState([]);
  const [enabled, setEnabled] = useState(false);
  const [targetHost, setTargetHost] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    send('get_security_state').then((r) => {
      if (!r || r.ok === false) return;
      setLogs(r.networkLogs || []);
      setEnabled(!!r.isNetworkLoggingEnabled);
      setTargetHost(r.networkTargetHost || '');
    });
    return onEvent((event, data) => {
      if (event === 'network_request') setLogs((p) => [data, ...p].slice(0, 200));
    });
  }, []);

  const toggle = useCallback((targetUrl) => {
    const next = !enabled;
    if (next && !targetUrl) { setError(errKey('no_site')); return Promise.resolve(false); }
    const access = next ? requestHostAccess() : Promise.resolve(true); // before any await
    return access.then(async (granted) => {
      if (!granted) { setError(errKey('permission_denied')); return false; }
      const res = await send('toggle_network_logging', { enabled: next, targetUrl });
      if (res?.isNetworkLoggingEnabled !== undefined) setEnabled(!!res.isNetworkLoggingEnabled);
      if (res?.networkTargetHost) setTargetHost(res.networkTargetHost);
      setError(res?.ok === false ? errKey(res.error) : '');
      return res?.ok !== false;
    });
  }, [enabled]);

  const clear = useCallback(() => { send('clear_network_logs'); setLogs([]); }, []);

  return { logs, enabled, targetHost, error, toggle, clear };
}
