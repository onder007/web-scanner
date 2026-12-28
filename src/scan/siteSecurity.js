// src/scan/siteSecurity.js
// Site-wide security: the page-level passive detectors run on every internal HTML page the
// link crawler fetches. The findings are grouped by type with the pages they occur on.
// Site-level checks (DNS, robots.txt, source maps, takeover) stay in the single-page security scan.

import { analyzeSecurityHeaders } from '../security/headerDetector.js';
import { evaluateCspDeep } from '../security/cspEvaluator.js';
import { analyzeCookies } from '../security/cookieDetector.js';
import { detectMixedContent } from '../security/mixedContentDetector.js';
import { analyzeFormSecurity } from '../security/formSecurityDetector.js';
import { detectMissingSri } from '../security/sriDetector.js';
import { detectTabnapping } from '../security/tabnappingDetector.js';
import { detectHeaderDisclosure, detectMetaDisclosure, detectDnsPrefetchLeakage } from '../security/infoDisclosureDetector.js';
import { sortFindings } from '../security/findingsModel.js';
import { findTags, getAttr, limitText, wholeTags } from '../security/htmlScan.js';
import { issueKey } from '../storage/historyDb.js';

export const SITE_SECURITY_PAGE_CAP = 200;

// Same shape as content_security.js collectForms(): { action, method, inputs: [{ name, type, autocomplete }] }.
export function parseForms(html, pageUrl) {
  const text = limitText(html);
  const lower = text.toLowerCase();
  const forms = [];
  for (const m of wholeTags(text).matchAll(/<form\b[^>]*>/gi)) {
    const start = m.index + m[0].length;
    const close = lower.indexOf('</form', start);
    const body = text.slice(start, close < 0 ? text.length : close);
    const inputs = [];
    for (const { name: tag, raw } of findTags(body, ['input', 'textarea', 'select'])) {
      const name = getAttr(raw, 'name') || getAttr(raw, 'id') || '';
      if (!name) continue;
      const type = tag === 'input' ? (getAttr(raw, 'type') || 'text').toLowerCase() : tag;
      inputs.push({ name, type, autocomplete: getAttr(raw, 'autocomplete') || '' });
    }
    let action = pageUrl;
    try {
      action = new URL(getAttr(m[0], 'action') || '', pageUrl).href;
    } catch { /* invalid action */ }
    forms.push({ action, method: (getAttr(m[0], 'method') || 'GET').toUpperCase(), inputs });
  }
  return forms;
}

/** Page-level findings (all kinds; addPageFindings drops passes) for one fetched page (headers from fetch, Set-Cookie from webRequest). */
export function pageSecurityFindings(pageUrl, headers, setCookies, html) {
  const origin = new URL(pageUrl).origin;
  const isHttps = pageUrl.startsWith('https://');
  const csp = headers.get('content-security-policy');
  return [
    ...analyzeSecurityHeaders(headers, pageUrl),
    ...(csp ? evaluateCspDeep(csp, pageUrl) : []),
    ...detectHeaderDisclosure(headers, pageUrl),
    ...(setCookies?.length ? analyzeCookies(setCookies, pageUrl, isHttps) : []),
    ...(isHttps ? detectMixedContent(html, pageUrl).findings : []),
    ...analyzeFormSecurity(parseForms(html, pageUrl), pageUrl, isHttps),
    ...detectMissingSri(html, pageUrl, origin),
    ...detectTabnapping(html, pageUrl, origin),
    ...detectMetaDisclosure(html, pageUrl),
    ...detectDnsPrefetchLeakage(html, pageUrl),
  ];
}

export const emptySiteSecurity = () => ({ pagesChecked: 0, byKey: {} });

/** agg is plain JSON (it is persisted with the crawl state). */
export function addPageFindings(agg, pageUrl, findings) {
  agg.pagesChecked++;
  for (const finding of findings) {
    if (finding.kind === 'pass') continue; // only issues and notes are grouped
    const hit = (agg.byKey[issueKey(finding)] ||= { finding, pages: [] });
    if (!hit.pages.includes(pageUrl)) hit.pages.push(pageUrl);
  }
}

/** → { pagesChecked, findings: [{ ...finding (first page's copy), pages: [url], pageCount }] } */
export function summarizeSiteSecurity(agg) {
  return {
    pagesChecked: agg.pagesChecked,
    findings: sortFindings(Object.values(agg.byKey).map(({ finding, pages }) => ({ ...finding, pages, pageCount: pages.length }))),
  };
}
