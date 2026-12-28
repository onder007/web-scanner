// Client report model: everything the paper shows, resolved in the report language.
// ReportScreen builds it from the live scan and renders <Paper>; for printing from the popup or side panel
// it is saved to chrome.storage.local.web_scanner_report and report.html renders the same <Paper> from it.
import { calculateCompliance } from '../security/complianceEngine.js';
import { sortFindings } from '../security/findingsModel.js';
import { getFixSnippets } from '../security/fixSnippetsEngine.js';
import { getFindingCopy } from '../utils/findingCopy.js';
import { translateEvidence } from '../utils/findingTranslator.js';
import { isIssue, slug, SEV_ORDER } from '../state/findings.js';
import { relPath } from '../state/target.js';

export const REPORT_KEY = 'web_scanner_report';
export const PLATFORM_LABEL = {
  nginx: 'Nginx', apache: 'Apache', cloudflare: 'Cloudflare', nextjs: 'Next.js', vite: 'Vite',
  express: 'Express', php: 'PHP', html: 'HTML', dns: 'DNS',
};
const UNIVERSAL = ['dns', 'html'];
const MAX_LINKS = 100; // Paper lists the first 100 broken links, the rest are in the CSV

/** The fix shown for a finding: the chosen platform, else DNS/HTML (platform-free), else `fallback`, else the first. */
export function pickSnippet(f, platform, fallback = 'nginx') {
  const s = getFixSnippets(f) || [];
  return s.find((x) => x.platform === platform) || s.find((x) => UNIVERSAL.includes(x.platform))
    || s.find((x) => x.platform === fallback) || s[0] || null;
}

/** Grade sentence after "Grade C, 8 issues.": the HTTPS cap reason, else "Start with: <top issue>." */
export function gradeWhy(letterGrade, top, lang, t) {
  if (letterGrade.cappedBy) {
    const r = letterGrade.reason[lang] || letterGrade.reason.en;
    const s = r.replace(/^[A-F+]+:\s*/, '');
    return s.charAt(0).toUpperCase() + s.slice(1);
  }
  return top ? t('report.startWith', { title: getFindingCopy(top, lang).title }) : '';
}

/** Issues worst first (top issue first); `first` = the worst severity present, `then` = the rest. */
export function orderIssues(findings) {
  const issues = sortFindings(findings.filter(isIssue));
  const { letterGrade } = calculateCompliance(findings);
  const i = issues.findIndex((f) => f.id === letterGrade.topIssueId);
  if (i > 0) issues.unshift(...issues.splice(i, 1));
  const worst = SEV_ORDER.find((s) => issues.some((f) => f.severity === s));
  const top = issues[0] || null;
  return {
    letterGrade, top,
    first: issues.filter((f) => f.severity === worst || f === top),
    then: issues.filter((f) => f.severity !== worst && f !== top),
  };
}

export const pageName = (url, host, t) => {
  const p = relPath(url, host);
  return p === '/' ? t('report.homePage') : p;
};

/**
 * @param {{ findings, summary, platform, host, date, links: null|{ rows, stats }, opts: { agency, logo, client, include:{fix,ev,links} } }} src
 * @param {'en'|'tr'} lang
 * @param t  makeT(lang)
 */
export function buildReport({ findings, summary, platform, host, date, links, opts }, lang, t) {
  const { letterGrade, top, first, then } = orderIssues(findings);
  const inc = opts.include;
  const item = (f) => {
    const fx = inc.fix ? pickSnippet(f, platform) : null;
    return {
      title: getFindingCopy(f, lang).title,
      slug: slug(f),
      sev: f.severity,
      evidence: inc.ev && f.evidence ? translateEvidence(f.evidence, lang, f) : '',
      fix: fx ? fx.code : '',
    };
  };
  let linkPart = null;
  if (inc.links && links) {
    const broken = links.rows;
    const rest = [t('hist.broken', { n: t.num(broken.length) })];
    if (links.stats.redirects) rest.push(t('hist.redirects', { n: links.stats.redirects }));
    linkPart = {
      line: t('report.linksLine', { n: t.num(links.stats.scannedUrls || links.rows.length), rest: rest.join(', ') }),
      rows: broken.slice(0, MAX_LINKS).map((r) => ({
        url: relPath(r.url, host),
        on: [...new Set((r.sources?.length ? r.sources.map((s) => s.page) : [r.foundOn || r.referer]).filter(Boolean))]
          .slice(0, 3).map((p) => pageName(p, host, t)).join(', '),
        status: r.statusCode === 0 ? t('report.noAnswer') : String(r.finalStatus || r.statusCode),
      })),
      more: Math.max(0, broken.length - MAX_LINKS),
    };
  }
  const agency = opts.agency.trim();
  return {
    lang,
    agency,
    initials: (agency.split(/\s+/).map((w) => w[0]).join('').slice(0, 2) || 'WS').toUpperCase(),
    logo: opts.logo || '',
    client: opts.client.trim(),
    host,
    date,
    grade: letterGrade.grade,
    issues: summary.issues,
    counts: { critical: summary.critical, high: summary.high, medium: summary.medium, low: summary.low },
    why: gradeWhy(letterGrade, top, lang, t),
    first: first.map(item),
    then: then.map(item),
    links: linkPart,
  };
}
