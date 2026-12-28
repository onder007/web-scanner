// View model of the Security and Whole-site reports: ordering, groups, grade line inputs,
// evidence rows and the detected server.
import { calculateCompliance } from '../../security/complianceEngine.js';
import { SEV_ORDER, isIssue, isNote, isPass } from '../../state/findings.js';
import { issueKey } from '../../storage/historyDb.js';
import { translateEvidence } from '../../utils/findingTranslator.js';

const SEV_RANK = Object.fromEntries(SEV_ORDER.map((s, i) => [s, i]));
const CONF_RANK = { high: 0, medium: 1, low: 2 };

/**
 * Splits findings and orders the issues: severity, then confidence; the grade's top issue first.
 * groups: "Fix these first" = issues of the worst severity present, "Then" = the rest.
 */
export function buildReport(findings) {
  const issues = findings.filter(isIssue);
  const { letterGrade } = calculateCompliance(findings);
  const ordered = [...issues].sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
    || (CONF_RANK[a.confidence] ?? 9) - (CONF_RANK[b.confidence] ?? 9));
  const ti = ordered.findIndex((f) => f.id === letterGrade.topIssueId);
  if (ti > 0) ordered.unshift(...ordered.splice(ti, 1));
  const worst = ordered[0]?.severity;
  return {
    grade: letterGrade.grade,
    cappedBy: letterGrade.cappedBy,
    top: ordered[0] || null,
    issues: ordered,
    first: ordered.filter((f, i) => i === 0 || f.severity === worst),
    notes: findings.filter(isNote),
    passed: findings.filter(isPass),
  };
}

/** Evidence rows: [labelKey, value, bad]. */
export function evidenceRows(f, t) {
  const url = f.url && !f.url.startsWith('dns://') ? f.url : f.url ? f.url.slice(6) : '';
  return [
    url && ['url', url],
    f.header && ['header', f.header],
    f.cookieName && ['cookie', f.cookieName],
    f.parameter && ['parameter', f.parameter],
    f.method && ['method', f.method],
    f.evidence && ['value', translateEvidence(f.evidence, t.lang, f), true],
    f.confidence && ['confidence', t('sec.conf.' + f.confidence)],
  ].filter(Boolean);
}

// Platform label of the fix engine -> the server name as it appears in headers
const TOKEN = { nginx: 'nginx|openresty', apache: 'apache|litespeed', express: 'express', nextjs: 'next\\.js', cloudflare: 'cloudflare', php: 'php' };
const LABEL = { nginx: 'Nginx', apache: 'Apache', cloudflare: 'Cloudflare', nextjs: 'Next.js', express: 'Express', php: 'PHP' };

/**
 * The detected server: { platform, label, server } or null when nothing was detected.
 * server is "nginx/1.18.0" when a finding's evidence shows it, else the platform label.
 */
export function detectedServer(platform, findings) {
  if (!platform || /^No server/.test(platform.reason?.en || '') || !LABEL[platform.platform]) return null;
  const re = new RegExp(`\\b(?:${TOKEN[platform.platform]})(?:\\/[\\d.]+)?`, 'i');
  let server = '';
  for (const f of findings) {
    if (f.evidence && (f.category === 'information-disclosure' || f.category === 'configuration')) {
      const m = String(f.evidence).match(re);
      if (m && (!server || m[0].includes('/'))) server = m[0];
      if (server.includes('/')) break;
    }
  }
  return { platform: platform.platform, label: LABEL[platform.platform], server: server || LABEL[platform.platform] };
}

/** Internal HTML pages a link scan of `host` found (the Whole site page count before they are checked). */
export function crawledPages(links, host) {
  if (!host || links.meta?.host !== host) return 0;
  if (links.siteSecurity?.pagesChecked) return links.siteSecurity.pagesChecked;
  return links.results.filter((r) => r.kind === 'internal' && /html/i.test(r.contentType || '') && r.finalStatus < 400 && r.statusCode !== 0).length;
}

/**
 * Whole-site findings of `host`, or null before the crawl checked any page. Checks the crawler
 * doesn't repeat per page (HTTPS, DNS, exposed files, page scripts) come from the single-page scan of
 * the same host and hold for the whole site (siteLevel).
 */
export function siteFindings(links, security, host) {
  const ss = host && links.meta?.host === host ? links.siteSecurity : null;
  if (!ss || ss.locked || !(ss.pagesChecked > 0)) return null;
  const keys = new Set(ss.findings.map(issueKey));
  const siteLevel = security.meta?.host === host
    ? security.findings.filter((f) => f.kind !== 'pass' && !keys.has(issueKey(f))).map((f) => ({ ...f, siteLevel: true }))
    : [];
  return [...ss.findings, ...siteLevel];
}
