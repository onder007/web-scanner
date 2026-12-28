/**
 * historyDb.js
 * Saves and retrieves scan history using chrome.storage.local.
 * Security scans live in 'securityHistory' (read by the history screen), link scans in 'linkHistory';
 * each list keeps the last 30 scans.
 */
import { calculateCompliance } from '../security/complianceEngine.js';
import { kindOf, summarizeFindings } from '../security/findingsModel.js';

const MAX_HISTORY = 30; // keep the last 30 scans
const MAX_LINK_KEYS = 2000; // Broken URLs kept per link scan; diff stops being exact past this
const KEYS = { security: 'securityHistory', links: 'linkHistory' };

/**
 * Stable key of a finding across scans: category + normalized title + header/cookie/parameter.
 * Counts and the plurals after them ("3 External Links") are normalized away.
 */
export function issueKey(f) {
  const text = String(f.title || '').toLowerCase().replace(/\s+/g, ' ').trim();
  const n = text.search(/\d/); // only the part after a count can change between scans ("1 Link" / "3 Links")
  const title = n < 0 ? text : text.slice(0, n) + text.slice(n).replace(/\d+/g, '#').replace(/s\b/g, '');
  return `${f.category || ''}:${title}:${f.header || f.cookieName || f.parameter || ''}`;
}

// Notes and passed checks are not issues: they never show up as "fixed" or "new".
const isIssue = (f) => kindOf(f) === 'issue';

async function save(type, item) {
  const key = KEYS[type];
  const data = await chrome.storage.local.get([key]);
  const history = [item, ...(data[key] || [])].slice(0, MAX_HISTORY);
  await chrome.storage.local.set({ [key]: history });
  return item;
}

export async function saveScanToHistory(url, stats, summary, findings) {
  try {
    const host = new URL(url).hostname;
    return await save('security', {
      id: Date.now().toString(),
      date: new Date().toISOString(),
      url,
      host,
      domain: host,
      type: 'security',
      grade: calculateCompliance(findings).letterGrade.grade,
      counts: summarizeFindings(findings),
      issueKeys: [...new Set(findings.filter(isIssue).map(issueKey))],
      summary,
      stats,
      // Very large data (evidence etc.) can be trimmed
      findings: findings.map(f => ({
        id: f.id,
        severity: f.severity,
        category: f.category,
        title: f.title,
        // the plain title of a login cookie differs (getFindingCopy reads the evidence, which isn't stored)
        ...(/session\/auth cookie/.test(f.evidence || '') && { session: true })
      }))
    });
  } catch (e) {
    console.error('Failed to save history:', e);
    return null;
  }
}

/** brokenUrls: URLs that answered >= 400 or not at all; they are the issue keys of a link scan. */
export async function saveLinkScanToHistory(url, stats, brokenUrls) {
  try {
    const host = new URL(url).hostname;
    const issueKeys = [...new Set(brokenUrls)];
    return await save('links', {
      id: Date.now().toString(),
      date: new Date().toISOString(),
      url,
      host,
      domain: host,
      type: 'links',
      grade: null,
      counts: { total: stats.scannedUrls, broken: issueKeys.length, redirects: stats.redirects, networkErrors: stats.networkErrors },
      issueKeys: issueKeys.slice(0, MAX_LINK_KEYS),
      stats,
    });
  } catch (e) {
    console.error('Failed to save history:', e);
    return null;
  }
}

/** type: 'security' (default, what the history screen shows), 'links', or 'all' (newest first). */
export async function getScanHistory(type = 'security') {
  if (type === 'all') {
    const data = await chrome.storage.local.get(Object.values(KEYS));
    return [...(data.securityHistory || []), ...(data.linkHistory || [])].sort((a, b) => (a.date < b.date ? 1 : -1));
  }
  const data = await chrome.storage.local.get([KEYS[type]]);
  return data[KEYS[type]] || [];
}

export async function clearScanHistory() {
  await chrome.storage.local.set({ securityHistory: [], linkHistory: [] });
}

/**
 * Compares a saved scan with the latest earlier scan of the same host and type.
 * @returns {Promise<null | { previousDate: string, previousGrade: string|null, fixed: string[], added: string[], unchanged: string[] }>}
 */
export async function diffWithPrevious(scan) {
  if (!scan?.issueKeys) return null;
  const history = await getScanHistory(scan.type || 'security');
  const prev = history.find((h) => h.id !== scan.id && h.host === scan.host && Array.isArray(h.issueKeys) && h.date <= scan.date);
  if (!prev) return null;
  const before = new Set(prev.issueKeys);
  const now = new Set(scan.issueKeys);
  return {
    previousDate: prev.date,
    previousGrade: prev.grade ?? null,
    fixed: prev.issueKeys.filter((k) => !now.has(k)),
    added: scan.issueKeys.filter((k) => !before.has(k)),
    unchanged: scan.issueKeys.filter((k) => before.has(k)),
  };
}
