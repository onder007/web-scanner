// Helpers shared by History, Diff, Report and Send.
import { issueKey } from '../../storage/historyDb.js';
import { summarizeFindings } from '../../security/findingsModel.js';
import { SEV_ORDER, isIssue } from '../../state/findings.js';
import { getFindingCopy } from '../../utils/findingCopy.js';

/** "2 medium, 5 low" (non-zero severities, worst first). */
export const sevList = (counts, t) => SEV_ORDER.filter((k) => counts[k]).map((k) => `${counts[k]} ${t('sevw.' + k)}`).join(', ');

const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
/** "10:24" when `date` is on the same day as `ref`, else "25 Sep". */
export function shortWhen(date, ref, t) {
  if (sameDay(date, ref)) {
    return new Date(date).toLocaleTimeString(t.lang === 'tr' ? 'tr-TR' : 'en-GB', { hour: '2-digit', minute: '2-digit' });
  }
  return t.when(date, { time: false });
}

/** Severity counts of a saved security scan (1.2 entries may lack counts). */
export const countsOf = (e) => (e.counts && e.counts.issues != null ? e.counts : summarizeFindings(e.findings || []));

/** Sites newest first, each with its entries newest first. */
export function groupBySite(items) {
  const map = new Map();
  for (const e of items) {
    const h = e.host || e.domain || '';
    if (!map.has(h)) map.set(h, []);
    map.get(h).push(e);
  }
  return [...map].map(([host, entries]) => ({ host, entries }));
}

/** Older security scan of the same site right before `e` (entries: newest first). */
export const previousOf = (e, entries) => entries.find((x) => x !== e && x.type === 'security' && x.host === e.host && x.date < e.date) || null;

/** Rescan comparison of two saved security scans. */
export function compare(e, prev) {
  const now = new Set(e.issueKeys || []);
  const before = new Set(prev.issueKeys || []);
  return {
    fixed: [...before].filter((k) => !now.has(k)),
    added: [...now].filter((k) => !before.has(k)),
    open: [...now].filter((k) => before.has(k)),
  };
}

/**
 * Saved findings keep only { id, severity, category, title }, so the header/cookie part of a key is matched by prefix.
 * Falls back to a finding rebuilt from the key ("category:title:").
 */
export function findingFor(key, findings = []) {
  const f = findings.find((x) => isIssue(x) && key.startsWith(issueKey(x)));
  if (f) return f;
  const [category, title] = key.split(':');
  return { id: key, category, title, severity: 'low' };
}

/** Plain copy of a saved finding: `session` (saved instead of the evidence) picks the login-cookie wording, as on the Security screen. */
export const copyOf = (f, lang) => getFindingCopy(f.session ? { ...f, evidence: 'session/auth cookie' } : f, lang);
