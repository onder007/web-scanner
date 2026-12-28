// src/security/passiveInputDetector.js
// Passive detection of SQL injection and XSS risk points.
//
// IMPORTANT LIMITATIONS:
// - No payload is ever generated.
// - No extra HTTP request is sent.
// - It only detects that "this point is worth manual review".
// - Results do not claim a confirmed vulnerability.

import { createFinding } from './findingsModel.js';

// ─── SQLi risk detection ─────────────────────────────────────────────────────

/**
 * Parameter name patterns with high SQLi risk.
 * These names suggest numeric, ID or database related values.
 */
const HIGH_RISK_PARAM_PATTERNS = [
  /^id$/i, /^uid$/i, /^user_?id$/i, /^product_?id$/i, /^item_?id$/i,
  /^order_?id$/i, /^cat_?id$/i, /^category_?id$/i, /^post_?id$/i,
  /^record_?id$/i, /^entry_?id$/i, /^account_?id$/i,
];

const MEDIUM_RISK_PARAM_PATTERNS = [
  /^(user|username|login|email)$/i,
  /^(search|q|query|keyword|term|s)$/i,
  /^(filter|sort|order|by|direction)$/i,
  /^(page|offset|limit|count|num)$/i,
  /^(category|cat|type|group|tag)$/i,
  /^(name|title|slug|ref|code)$/i,
];

/**
 * Determines the SQLi risk level of a parameter.
 * @param {string} name - Parameter name
 * @returns {'high'|'medium'|'low'} risk
 */
function getSqliParamRisk(name) {
  if (HIGH_RISK_PARAM_PATTERNS.some(p => p.test(name))) return 'high';
  if (MEDIUM_RISK_PARAM_PATTERNS.some(p => p.test(name))) return 'medium';
  return 'low';
}

/**
 * Analyzes URL parameters for SQLi risk.
 * @param {Array<{name: string, value: string, url: string, method: string}>} params
 * @param {string} pageUrl
 * @returns {Object[]} findings
 */
export function detectSqliRiskFromParams(params, pageUrl) {
  const findings = [];
  const reported = new Set();

  for (const param of params) {
    const dedupKey = `sqli::${param.url}::${param.name}`;
    if (reported.has(dedupKey)) continue;
    reported.add(dedupKey);

    const risk = getSqliParamRisk(param.name);

    // Every parameter is a potential point, but severity differs
    const severity = risk === 'high' ? 'low' : 'info';
    const confidence = risk === 'high' ? 'low' : 'info';

    findings.push(createFinding({
      category: 'sql-injection-risk',
      title: 'Potential SQL Injection Input Point',
      severity,
      confidence: 'low', // passive detection: always low confidence
      url: param.url,
      parameter: param.name,
      method: param.method || 'GET',
      evidence: `User-controlled query parameter "${param.name}" detected.${risk === 'high' ? ' Parameter name suggests it may be used in database queries.' : ''}`,
      recommendation: 'Manual verification required. If this parameter is used in SQL queries, ensure parameterized queries or prepared statements are used. This is NOT a confirmed vulnerability.',
    }));
  }

  return findings;
}

/**
 * Analyzes form inputs for SQLi risk.
 * @param {Array<{action: string, method: string, inputs: Array<{name: string, type: string}>}>} forms
 * @param {string} pageUrl
 * @returns {Object[]} findings
 */
export function detectSqliRiskFromForms(forms, pageUrl) {
  const findings = [];

  for (const form of forms) {
    for (const input of (form.inputs || [])) {
      // Skip password and hidden fields
      if (input.type === 'password' || input.type === 'hidden' || input.type === 'submit' || input.type === 'button' || input.type === 'reset') continue;
      if (!input.name) continue;

      const risk = getSqliParamRisk(input.name);
      if (risk === 'low') continue; // report only medium and high risk

      const dedupKey = `sqli-form::${form.action}::${input.name}`;
      const findings_set = new Set(findings.map(f => `${f.url}::${f.parameter}`));
      if (findings_set.has(`${form.action}::${input.name}`)) continue;

      findings.push(createFinding({
        category: 'sql-injection-risk',
        title: 'Potential SQL Injection Input Point (Form)',
        severity: 'info',
        confidence: 'low',
        url: form.action || pageUrl,
        parameter: input.name,
        method: (form.method || 'GET').toUpperCase(),
        evidence: `Form input field "${input.name}" (type: ${input.type || 'text'}) on form submitted to "${form.action || pageUrl}".`,
        recommendation: 'Manual verification required. Ensure all form inputs are sanitized and parameterized queries are used. This is NOT a confirmed vulnerability.',
      }));
    }
  }

  return findings;
}

// ─── XSS risk detection ──────────────────────────────────────────────────────

/**
 * Dangerous DOM sink patterns, searched in the page source.
 */
const DOM_SINK_PATTERNS = [
  { pattern: /\binnerHTML\s*\+?=(?!=)/, label: 'innerHTML assignment', severity: 'low' },
  { pattern: /\bouterHTML\s*\+?=(?!=)/, label: 'outerHTML assignment', severity: 'low' },
  { pattern: /\binsertAdjacentHTML\s*\(/, label: 'insertAdjacentHTML()', severity: 'low' },
  { pattern: /\bdocument\.write\s*\(/, label: 'document.write()', severity: 'low' },
  { pattern: /\bdocument\.writeln\s*\(/, label: 'document.writeln()', severity: 'low' },
  { pattern: /(?:^|[^.\w$])eval\s*\(/, label: 'eval()', severity: 'low' },
  { pattern: /\bsetTimeout\s*\(\s*["'`]/, label: 'setTimeout with string', severity: 'low' },
  { pattern: /\bsetInterval\s*\(\s*["'`]/, label: 'setInterval with string', severity: 'low' },
  { pattern: /\blocation\s*\.\s*href\s*=(?!=)/, label: 'location.href assignment', severity: 'info' },
  { pattern: /\blocation\s*\.\s*hash\s*=(?!=)/, label: 'location.hash assignment', severity: 'info' },
];

/**
 * Analyzes inline scripts and DOM sinks.
 * @param {string[]} inlineScripts - Inline script contents returned by the content script
 * @param {string} pageUrl
 * @returns {Object[]} findings
 */
export function detectXssRiskFromScripts(inlineScripts, pageUrl) {
  if (!inlineScripts || inlineScripts.length === 0) return [];

  // One finding per page: all sink types found are listed together
  const found = DOM_SINK_PATTERNS.filter(sinkDef => inlineScripts.some(code =>
    typeof code === 'string' && sinkDef.pattern.test(code.slice(0, 200000))));
  if (found.length === 0) return [];

  return [createFinding({
    category: 'xss-risk',
    title: 'Potential XSS Sink Detected',
    severity: found.some(s => s.severity === 'low') ? 'low' : 'info',
    confidence: 'low',
    url: pageUrl,
    evidence: `Potentially unsafe DOM manipulation patterns found in inline scripts: ${found.map(s => s.label).join(', ')}. If user-controlled data reaches these sinks without sanitization, XSS may be possible.`,
    recommendation: 'Manual verification required. Review all data passed to DOM manipulation functions. Use textContent instead of innerHTML where possible. This is NOT a confirmed vulnerability.',
  })];
}

/**
 * Flags URL parameters for XSS reflection risk.
 * @param {Array<{name: string, url: string}>} params
 * @param {string} pageUrl
 * @returns {Object[]} findings
 */
export function detectXssRiskFromParams(params, pageUrl) {
  if (!params || params.length === 0) return [];

  const findings = [];
  // Every query parameter is a potential reflected XSS point
  // Produce only one general finding (to avoid spam)
  if (params.length > 0) {
    const paramNames = params.map(p => p.name).slice(0, 5).join(', ');
    findings.push(createFinding({
      category: 'xss-risk',
      title: 'URL Parameters May Be Reflected in Page',
      severity: 'info',
      confidence: 'low',
      url: pageUrl,
      evidence: `URL query parameters detected (${paramNames}${params.length > 5 ? ', ...' : ''}). If these are reflected in the page without encoding, reflected XSS may be possible.`,
      recommendation: 'Manual verification required. Check if URL parameters appear in the rendered page. If so, ensure proper output encoding is applied. This is NOT a confirmed vulnerability.',
    }));
  }

  return findings;
}
