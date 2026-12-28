// src/security/formSecurityDetector.js
// Form security analysis:
// missing CSRF token, autocomplete on password fields, HTTP action, GET with password.

import { createFinding } from './findingsModel.js';

// Common field names used for CSRF tokens
// (any hidden field with csrf or xsrf in its name also counts as a token)
const CSRF_TOKEN_NAMES = new Set([
  '_token', 'token', 'csrfmiddlewaretoken', '__requestverificationtoken', 'authenticity_token',
  'form_key', 'nonce', 'wp_nonce', '_wpnonce', 'antiforgerytoken', 'form_token', 'form_build_id',
]);
const CSRF_NAME_PATTERN = /csrf|xsrf/i;

// Is the parameter name exactly a password field (passengers, passport, bypass do not match)
const PASSWORD_PARAM_NAME = /^(?:.*[_-])?(?:password|passwd|pwd|pass|secret)$/i;

/**
 * @param {Array} forms - form list from content_security.js
 * @param {string} pageUrl
 * @param {boolean} isHttps
 * @returns {Object[]}
 */
export function analyzeFormSecurity(forms, pageUrl, isHttps) {
  if (!forms || forms.length === 0) return [];
  const findings = [];

  for (const form of forms) {
    const action = form.action || pageUrl;
    const method = (form.method || 'get').toLowerCase();
    const inputs = form.inputs || [];
    // A password field is decided only by type="password". Guessing by name causes false positives
    const passwordInputs = inputs.filter(inp => inp.type === 'password');
    const hasPasswordField = passwordInputs.length > 0;
    let sameOriginAction = true;
    try { sameOriginAction = new URL(action, pageUrl).origin === new URL(pageUrl).origin; } catch { /* relative */ }

    // ── 1. Missing CSRF token (only forms sent to our own origin) ──
    if (method === 'post' && sameOriginAction) {
      const hiddenInputs = inputs.filter(inp => inp.type === 'hidden');
      const hasCsrfToken = hiddenInputs.some(inp => {
        const name = (inp.name || '').toLowerCase();
        return CSRF_TOKEN_NAMES.has(name) || CSRF_NAME_PATTERN.test(name);
      });

      if (!hasCsrfToken) {
        findings.push(createFinding({
          category: 'form-security',
          title: 'POST Form Missing CSRF Token',
          severity: 'low',
          confidence: 'low',
          url: action,
          evidence: `A POST form${action !== pageUrl ? ` submitting to "${action.substring(0, 80)}"` : ''} does not appear to contain a CSRF token hidden field. Without CSRF protection, authenticated users may be tricked into submitting unintended requests.`,
          recommendation: 'Implement CSRF tokens on all state-changing forms. Use framework-provided CSRF protection mechanisms (Laravel: @csrf, Django: {% csrf_token %}, Rails: protect_from_forgery).',
        }));
      }
    }

    // ── 2. autocomplete="on" on a password field ─────────────────────────
    if (hasPasswordField) {
      const autocompleteOnPass = passwordInputs.some(inp => {
        const ac = (inp.autocomplete || '').toLowerCase();
        return ac === 'on' || ac === ''; // the default is 'on'
      });

      if (autocompleteOnPass) {
        findings.push(createFinding({
          category: 'form-security',
          title: 'Password Field Allows Browser Autocomplete',
          severity: 'info',
          confidence: 'medium',
          url: action,
          evidence: 'A password field has no autocomplete hint (or autocomplete="on"). The browser may offer to save or fill the password.',
          recommendation: 'Set autocomplete="current-password" or "new-password" so password managers fill the right field. Turning autofill off is no longer recommended, and most browsers ignore autocomplete="off" on password fields.',
        }));
      }
    }

    // ── 3. HTTP action on an HTTPS page ──────────────────────────────────
    if (isHttps && action && action.startsWith('http://')) {
      findings.push(createFinding({
        category: 'form-security',
        title: 'Form Submits Over HTTP from HTTPS Page (Mixed Form)',
        severity: 'high',
        confidence: 'high',
        url: pageUrl,
        evidence: `A form on this HTTPS page submits data to an HTTP endpoint: "${action.substring(0, 100)}". Form data will be transmitted in plaintext and may be intercepted.`,
        recommendation: 'Update the form action to use HTTPS. Never submit sensitive data over HTTP.',
      }));
    }

    // ── 4. Password form with GET method ────────────────────────────────
    if (method === 'get' && hasPasswordField) {
      findings.push(createFinding({
        category: 'form-security',
        title: 'Password Form Using GET Method — Credentials in URL',
        severity: 'high',
        confidence: 'high',
        url: action,
        evidence: 'A form containing a password field uses the GET method. This will append credentials to the URL, exposing them in browser history, server logs, and Referer headers.',
        recommendation: 'Change the form method to POST for any form containing passwords or sensitive data.',
      }));
    }

    // ── 5. Is there a password in an action URL parameter ─────────────
    if (action && action !== pageUrl) {
      try {
        const actionUrl = new URL(action, pageUrl);
        for (const [key, value] of actionUrl.searchParams) {
          if (PASSWORD_PARAM_NAME.test(key)) {
            findings.push(createFinding({
              category: 'form-security',
              title: 'Password-Related Parameter in Form Action URL',
              severity: 'medium',
              confidence: 'medium',
              url: pageUrl,
              parameter: key,
              evidence: `Form action URL contains a parameter named "${key}" which may carry sensitive data in the URL.`,
              recommendation: 'Remove sensitive parameters from form action URLs. Use POST body for credential transmission.',
            }));
          }
        }
      } catch { /* ignore */ }
    }
  }

  return findings;
}
