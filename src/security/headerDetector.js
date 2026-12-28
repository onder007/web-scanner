// src/security/headerDetector.js
// HTTP security header analysis: pure function, testable

import { createFinding } from './findingsModel.js';

/**
 * Definitions of the security headers to check.
 * name: header name (lowercase)
 * title: title shown to the user
 * severity: how much it matters if missing
 * recommendation: suggested fix
 * validate: optional, takes (value, all headers) and returns 'present'|'weak'|'missing'
 * httpsOnly: meaningful only on HTTPS pages (browsers ignore HSTS over HTTP)
 */
const SECURITY_HEADERS = [
  {
    name: 'strict-transport-security',
    title: 'Strict-Transport-Security (HSTS)',
    severity: 'medium',
    httpsOnly: true,
    recommendation: 'Add the Strict-Transport-Security header with max-age=31536000 (one year). Add includeSubDomains only after every subdomain works over HTTPS.',
    validate: (value) => {
      if (!value) return 'missing';
      const maxAge = parseInt((value.match(/max-age=(\d+)/i) || [])[1] || '0', 10);
      if (maxAge < 86400) return 'weak'; // less than 1 day
      return 'present';
    },
  },
  {
    name: 'content-security-policy',
    title: 'Content-Security-Policy (CSP)',
    severity: 'medium',
    recommendation: 'Implement a Content Security Policy to prevent XSS and data injection attacks. Start with a restrictive policy and loosen as needed.',
    // Policy content is evaluated in cspEvaluator.js
  },
  {
    name: 'x-content-type-options',
    title: 'X-Content-Type-Options',
    severity: 'low',
    recommendation: 'Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing attacks.',
    validate: (value) => {
      if (!value) return 'missing';
      if (value.toLowerCase().trim() !== 'nosniff') return 'weak';
      return 'present';
    },
  },
  {
    name: 'x-frame-options',
    title: 'X-Frame-Options',
    severity: 'low',
    recommendation: 'Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking attacks.',
    validate: (value, headers) => {
      // CSP frame-ancestors replaces X-Frame-Options in modern browsers (XFO is ignored when present).
      // '*' or a bare scheme (https:) lets every site frame the page, so it does not count as protection.
      const ancestors = (headers?.get('content-security-policy') || '').match(/(?:^|[;,])\s*frame-ancestors\s+([^;,]*)/i);
      if (ancestors) {
        const sources = ancestors[1].trim().toLowerCase().split(/\s+/);
        return sources.some(s => ['*', 'http:', 'https:', 'data:'].includes(s)) ? 'weak' : 'present';
      }
      if (!value) return 'missing';
      const v = value.toUpperCase().trim();
      if (v === 'DENY' || v === 'SAMEORIGIN') return 'present';
      return 'weak';
    },
  },
  {
    name: 'referrer-policy',
    title: 'Referrer-Policy',
    severity: 'low',
    recommendation: 'Add Referrer-Policy to control how much referrer information is sent with requests. Consider using no-referrer or strict-origin-when-cross-origin.',
    validate: (value) => {
      if (!value) return 'missing';
      return 'present';
    },
  },
  {
    name: 'permissions-policy',
    title: 'Permissions-Policy',
    severity: 'info',
    recommendation: 'Consider adding Permissions-Policy to control browser features. Example: Permissions-Policy: geolocation=(), microphone=()',
    validate: (value) => {
      if (!value) return 'missing';
      return 'present';
    },
  },
];

/**
 * Analyzes fetch response headers and returns findings.
 * @param {Headers} headers - Fetch API Headers object
 * @param {string} pageUrl - URL of the analyzed page
 * @returns {Object[]} findings array
 */
export function analyzeSecurityHeaders(headers, pageUrl) {
  const findings = [];
  const isHttps = (pageUrl || '').startsWith('https://');

  // Response headers may be inaccessible because of the browser or CORS
  // if headers is null, return "unable to inspect"
  if (!headers) {
    findings.push(createFinding({
      category: 'headers',
      title: 'Security Headers Could Not Be Inspected',
      severity: 'info',
      confidence: 'high',
      url: pageUrl,
      evidence: 'Browser or CORS policy prevented access to response headers.',
      recommendation: 'Manually inspect security headers using browser DevTools or an online header checker.',
    }));
    return findings;
  }

  for (const def of SECURITY_HEADERS) {
    if (def.httpsOnly && !isHttps) continue; // the 'HTTPS Not Enabled' finding already covers this case

    let rawValue = null;
    try {
      rawValue = headers.get(def.name);
    } catch {
      // header access failed
    }

    const status = def.validate ? def.validate(rawValue, headers) : (rawValue ? 'present' : 'missing');

    if (status === 'missing') {
      findings.push(createFinding({
        category: 'headers',
        title: `Missing Security Header: ${def.title}`,
        severity: def.severity,
        confidence: 'high',
        url: pageUrl,
        header: def.name,
        evidence: `The ${def.title} header was not found in the response.`,
        recommendation: def.recommendation,
      }));
    } else if (status === 'weak') {
      findings.push(createFinding({
        category: 'headers',
        title: `Weak Security Header: ${def.title}`,
        severity: 'low',
        confidence: 'high',
        url: pageUrl,
        header: def.name,
        evidence: `The ${def.title} header is present but may have a weak configuration.`,
        recommendation: def.recommendation,
      }));
    } else if (status === 'present') {
      findings.push(createFinding({
        kind: 'pass',
        category: 'headers',
        title: `Security Header Present: ${def.title}`,
        severity: 'info',
        confidence: 'high',
        url: pageUrl,
        header: def.name,
        evidence: `The ${def.title} header is set.`,
        recommendation: '',
      }));
    }
  }

  return findings;
}

/**
 * HTTPS check. The decision uses the page address after redirects:
 * a site entered with http:// that redirects to https:// counts as using HTTPS.
 * @param {string} pageUrl - Scanned address
 * @param {string} [finalUrl] - address after fetch followed redirects
 * @returns {Object[]} findings
 */
export function checkHttps(pageUrl, finalUrl = pageUrl) {
  if (!(finalUrl || '').startsWith('https://')) {
    return [createFinding({
      category: 'https',
      title: 'HTTPS Not Enabled',
      severity: 'medium',
      confidence: 'high',
      url: pageUrl,
      evidence: 'The page is served over HTTP. Data transmitted between the browser and server is not encrypted.',
      recommendation: 'Enable HTTPS using a valid TLS certificate. Consider redirecting all HTTP traffic to HTTPS and enabling HSTS.',
    })];
  }
  return [createFinding({
    kind: 'pass',
    category: 'https',
    title: 'HTTPS Enabled',
    severity: 'info',
    confidence: 'high',
    url: finalUrl,
    evidence: 'The page is served over HTTPS.',
    recommendation: '',
  })];
}

/**
 * Returns the header list as a summary table (for the UI).
 * @param {Headers} headers
 * @returns {Object[]} [{ name, title, status: 'present'|'missing'|'weak'|'unknown' }]
 */
export function getHeaderSummary(headers) {
  return SECURITY_HEADERS.map(def => {
    let rawValue = null;
    let status = 'unknown';
    try {
      if (headers) {
        rawValue = headers.get(def.name);
        status = def.validate ? def.validate(rawValue, headers) : (rawValue ? 'present' : 'missing');
      }
    } catch {
      status = 'unknown';
    }
    return { name: def.name, title: def.title, status };
  });
}
