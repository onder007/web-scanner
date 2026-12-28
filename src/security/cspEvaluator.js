// src/security/cspEvaluator.js
// Splits the Content-Security-Policy header into directives and evaluates script sources:
// 'unsafe-inline', 'unsafe-eval', sources that allow everything, object-src and base-uri.

import { createFinding } from './findingsModel.js';

// "a b; c d" → Map { a => [b], c => [d] } (if a directive repeats, the first one applies)
function parsePolicy(text) {
  const directives = new Map();
  for (const part of text.split(';')) {
    const [name, ...sources] = part.trim().toLowerCase().split(/\s+/);
    if (name && !directives.has(name)) directives.set(name, sources);
  }
  return directives;
}

// without script-src, default-src applies
const scriptSources = (d) => d.get('script-src') ?? d.get('default-src');
const hasNonceOrHash = (src) => src.some(s => /^'(nonce-|sha256-|sha384-|sha512-)/.test(s) || s === "'strict-dynamic'");
const ANY_SOURCE = new Set(['*', 'http:', 'https:', 'data:']);

/**
 * Evaluates a CSP header value.
 * @param {string} cspHeader - Raw CSP string (several policies may be joined with commas)
 * @param {string} pageUrl - Target URL
 * @returns {Object[]} findings
 */
export function evaluateCspDeep(cspHeader, pageUrl) {
  const findings = [];
  if (!cspHeader || typeof cspHeader !== 'string') return findings;

  // All policies apply: a weakness is reported only if every one of them has it
  const policies = cspHeader.split(',').map(parsePolicy);
  const all = (check) => policies.every(check);
  const add = (title, severity, evidence, recommendation) => findings.push(createFinding({
    category: 'headers',
    title,
    severity,
    confidence: 'high',
    url: pageUrl,
    header: 'content-security-policy',
    evidence,
    recommendation,
  }));

  // 0. Script sources are not restricted at all (only frame-ancestors etc.)
  if (all(d => !scriptSources(d))) {
    add('CSP Does Not Restrict Script Sources', 'low',
      'The Content-Security-Policy has no script-src or default-src directive, so it does not limit which scripts can run.',
      "Add a script policy, for example: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'.");
    return findings;
  }

  // 1. 'unsafe-inline' (browsers ignore it when a nonce, hash or 'strict-dynamic' is present)
  if (all(d => { const s = scriptSources(d); return !s || (s.includes("'unsafe-inline'") && !hasNonceOrHash(s)); })) {
    add("CSP Allows Inline Scripts ('unsafe-inline')", 'medium',
      "The script policy (script-src, or default-src if script-src is missing) includes 'unsafe-inline' without a nonce or hash. Injected inline scripts would be allowed to run, so the CSP gives little XSS protection.",
      "Remove 'unsafe-inline' from script-src. Allow the inline scripts you need with a nonce ('nonce-...') or a hash ('sha256-...').");
  }

  // 2. 'unsafe-eval'
  if (all(d => { const s = scriptSources(d); return !s || s.includes("'unsafe-eval'"); })) {
    add("CSP Allows eval() ('unsafe-eval')", 'low',
      "The script policy includes 'unsafe-eval', which allows eval(), new Function() and string arguments to setTimeout(). This makes DOM XSS easier to exploit.",
      "Refactor code that relies on eval() and remove 'unsafe-eval' from script-src.");
  }

  // 3. Sources that allow everything: a bare *, http:, https:, data:
  if (all(d => { const s = scriptSources(d); return !s || (!s.includes("'strict-dynamic'") && s.some(x => ANY_SOURCE.has(x))); })) {
    add('CSP Script Policy Allows Any Host', 'medium',
      'The script policy contains a source such as *, https:, http: or data: that matches scripts from any host. Host wildcards like https://*.example.com are not counted.',
      "List the exact script hosts you use instead of *, https: or data:, or use nonces with 'strict-dynamic'.");
  }

  // 4. object-src 'none' (without it, default-src applies)
  if (all(d => { const s = d.get('object-src') ?? d.get('default-src'); return !(s && s.length === 1 && s[0] === "'none'"); })) {
    add("Missing object-src 'none' in CSP", 'low',
      "Neither object-src nor default-src is set to 'none'. Plugin content (<object>, <embed>) is not blocked by the policy.",
      "Add object-src 'none' to the Content-Security-Policy.");
  }

  // 5. base-uri (does not fall back to default-src)
  if (all(d => !d.has('base-uri'))) {
    add("Missing base-uri Restriction in CSP", 'low',
      "The policy has no base-uri directive. An injected <base href> tag could change where relative script URLs load from.",
      "Add base-uri 'self' (or base-uri 'none') to the Content-Security-Policy.");
  }

  return findings;
}
