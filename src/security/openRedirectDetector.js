// src/security/openRedirectDetector.js
// Detects open redirect risk points in URL parameters.
// Passive: no test URL is sent, only parameter names are examined.

import { createFinding } from './findingsModel.js';

// Parameter names commonly used for redirects
const REDIRECT_PARAM_NAMES = new Set([
  'redirect', 'redirect_to', 'redirect_url', 'redirecturl', 'redirecturi',
  'return', 'return_to', 'returnurl', 'returnto', 'return_url',
  'next', 'next_url',
  'url', 'goto', 'go', 'dest', 'destination',
  'target', 'redir', 'r', 'u',
  'location', 'back', 'backurl',
  'continue', 'forward', 'link',
  'callback', 'callback_url', 'callbackurl',
  'success_url', 'failure_url', 'cancel_url',
  'success', 'error_url', 'after_login',
]);

// Checks that the value looks like a URL
function looksLikeUrl(value) {
  if (!value) return false;
  return value.startsWith('http') || value.startsWith('//') || value.startsWith('/');
}

/**
 * Detects open redirect risk points from URL parameters.
 * @param {Array<{name: string, value: string, source: string}>} params
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export function detectOpenRedirect(params, pageUrl) {
  if (!params || params.length === 0) return [];
  const findings = [];
  const flagged = new Set();

  for (const param of params) {
    const name = (param.name || '').toLowerCase().trim();
    if (!name) continue;
    if (flagged.has(name)) continue;

    const isRedirectParam = REDIRECT_PARAM_NAMES.has(name);
    const valueLooksLikeUrl = looksLikeUrl(param.value);

    if (!isRedirectParam && !valueLooksLikeUrl) continue;

    const isHighConfidence = isRedirectParam && valueLooksLikeUrl;
    const isMediumConfidence = isRedirectParam || valueLooksLikeUrl;

    if (!isMediumConfidence) continue;

    flagged.add(name);
    findings.push(createFinding({
      category: 'open-redirect',
      title: `Potential Open Redirect Parameter: "${param.name}"`,
      severity: 'low',
      confidence: isHighConfidence ? 'medium' : 'low',
      url: pageUrl,
      parameter: param.name,
      evidence: `URL parameter "${param.name}"${valueLooksLikeUrl ? ` with a URL-like value "${param.value?.substring(0, 60)}"` : ''} may control a redirect. If user-controlled input is not validated against an allowlist, this could enable open redirect attacks.`,
      recommendation: 'Validate redirect destinations against a strict allowlist of permitted URLs or paths. Never redirect to arbitrary user-supplied URLs. Consider using relative paths only.',
    }));
  }

  return findings;
}

/**
 * Open redirect pattern detection from HTML form actions.
 * @param {Array<{action: string, method: string}>} forms
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export function detectOpenRedirectInForms(forms, pageUrl) {
  if (!forms || forms.length === 0) return [];
  const findings = [];

  for (const form of forms) {
    if (!form.action) continue;
    const actionLower = form.action.toLowerCase();

    // Is there a redirect param in the form action?
    try {
      const actionUrl = new URL(form.action, pageUrl);
      for (const [key] of actionUrl.searchParams) {
        if (REDIRECT_PARAM_NAMES.has(key.toLowerCase())) {
          findings.push(createFinding({
            category: 'open-redirect',
            title: `Open Redirect Parameter in Form Action: "${key}"`,
            severity: 'low',
            confidence: 'medium',
            url: pageUrl,
            parameter: key,
            evidence: `Form action URL contains redirect parameter "${key}": ${form.action.substring(0, 100)}`,
            recommendation: 'Validate form redirect destinations server-side against an allowlist.',
          }));
          break;
        }
      }
    } catch { /* invalid URL */ }
  }

  return findings;
}
