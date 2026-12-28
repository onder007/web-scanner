// src/security/infoDisclosureDetector.js
// Detects response headers and meta tags that leak server or technology information.

import { createFinding } from './findingsModel.js';
import { findTags, getAttr } from './htmlScan.js';

// ── Response headers that leak information ──────────────────────────────────
const DISCLOSURE_HEADERS = [
  {
    header: 'server',
    pattern: /(.+\/[\d.]+)/i, // Apache/2.4.51, nginx/1.18.0
    title: 'Server Version Disclosed',
    recommendation: 'Configure the server to suppress version information. In Apache: "ServerTokens Prod". In Nginx: "server_tokens off".',
  },
  {
    header: 'x-powered-by',
    pattern: /.+/,
    title: 'Backend Technology Disclosed via X-Powered-By',
    recommendation: 'Remove the X-Powered-By header. In PHP: "expose_php = Off". In Express.js: app.disable("x-powered-by").',
  },
  {
    header: 'x-generator',
    pattern: /.+/,
    title: 'CMS/Generator Disclosed via X-Generator',
    recommendation: 'Remove or suppress the X-Generator header from your CMS configuration.',
  },
  {
    header: 'x-aspnet-version',
    pattern: /.+/,
    title: '.NET Framework Version Disclosed',
    recommendation: 'Add <httpRuntime enableVersionHeader="false" /> to Web.config.',
  },
  {
    header: 'x-aspnetmvc-version',
    pattern: /.+/,
    title: 'ASP.NET MVC Version Disclosed',
    recommendation: 'In Application_Start: MvcHandler.DisableMvcResponseHeader = true.',
  },
  {
    header: 'x-drupal-cache',
    pattern: /.+/,
    title: 'Drupal CMS Detected via Response Header',
    recommendation: 'Consider suppressing CMS-specific headers. Keep Drupal updated.',
  },
  {
    header: 'x-wordpress-cache',
    pattern: /.+/,
    title: 'WordPress Detected via Response Header',
    recommendation: 'Keep WordPress and all plugins updated. Consider using a security plugin.',
  },
  {
    header: 'x-runtime',
    pattern: /^\d+(\.\d+)?$|ruby/i, // Rack::Runtime sends seconds, e.g. 0.012
    confidence: 'medium', // other Rack apps send it too
    title: 'Ruby on Rails Application Detected',
    recommendation: 'Suppress the X-Runtime header in production (config.middleware.delete Rack::Runtime).',
  },
  {
    header: 'x-debug-token',
    pattern: /.+/,
    title: 'Symfony Debug Token Exposed',
    severity: 'high',
    recommendation: 'Disable the Symfony Profiler in production. Set APP_ENV=prod.',
  },
  {
    header: 'x-debug-token-link',
    pattern: /.+/,
    title: 'Symfony Debug Profiler Link Exposed',
    severity: 'high',
    recommendation: 'Disable the Symfony Profiler in production. Set APP_ENV=prod.',
  },
];

// ── Meta tag information leak rules ────────────────────────────────────────
// match(meta tag) → matched content or null
const META_DISCLOSURE_PATTERNS = [
  {
    // <meta name="generator" content="WordPress 6.1.1">
    match: (raw) => ((getAttr(raw, 'name') || '').toLowerCase() === 'generator' ? getAttr(raw, 'content') : null),
    title: 'CMS/Generator Version Disclosed in Meta Tag',
    getEvidence: (value) => `Generator meta tag found: "${value.substring(0, 100)}"`,
    recommendation: 'Remove or suppress the generator meta tag. In WordPress: remove_action("wp_head", "wp_generator").',
    severity: 'low',
  },
  {
    // <meta name="author" content="John Doe">
    match: (raw) => ((getAttr(raw, 'name') || '').toLowerCase() === 'author' ? getAttr(raw, 'content') : null),
    title: 'Author Name Disclosed in Meta Tag',
    getEvidence: (value) => `Author meta tag found: "${value.substring(0, 100)}"`,
    recommendation: 'Consider removing the author meta tag from public-facing pages to reduce personal information exposure.',
    severity: 'info',
  },
  {
    // <meta http-equiv="X-UA-Compatible" content="IE=EmulateIE7">
    match: (raw) => {
      if ((getAttr(raw, 'http-equiv') || '').toLowerCase() !== 'x-ua-compatible') return null;
      const content = getAttr(raw, 'content') || '';
      return /^IE=(?:Emulate)?IE[5-9]$/i.test(content.trim()) ? content : null;
    },
    title: 'Legacy Internet Explorer Compatibility Mode Enabled',
    getEvidence: () => 'X-UA-Compatible meta tag forces old IE rendering mode, which may bypass modern security controls.',
    recommendation: 'Remove legacy X-UA-Compatible meta tags. Modern browsers do not require this.',
    severity: 'low',
  },
];

// ── DNS prefetch hostname leak ───────────────────────────────────────────────
// (.dev is a public TLD, so it is not in the list)
const INTERNAL_HOSTNAME_PATTERN = /\.(internal|local|corp|intranet|lan|staging|test|uat)(?=\.|$)/i;

// ── Main detectors ─────────────────────────────────────────────────────────

/**
 * Detects information leaks from response headers.
 * @param {Headers|null} headers
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export function detectHeaderDisclosure(headers, pageUrl) {
  if (!headers) return [];
  const findings = [];

  for (const rule of DISCLOSURE_HEADERS) {
    const value = headers.get(rule.header);
    if (!value) continue;
    if (!rule.pattern.test(value)) continue;

    findings.push(createFinding({
      category: 'information-disclosure',
      title: rule.title,
      severity: rule.severity || 'low',
      confidence: rule.confidence || 'high',
      url: pageUrl,
      header: rule.header,
      evidence: `Response header "${rule.header}: ${value.substring(0, 100)}" reveals technology information that attackers can use to target known vulnerabilities.`,
      recommendation: rule.recommendation,
    }));
  }

  return findings;
}

/**
 * Detects information leaks from HTML meta tags.
 * @param {string} html
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export function detectMetaDisclosure(html, pageUrl) {
  if (!html) return [];
  const findings = [];

  const metas = findTags(html, ['meta']);
  for (const rule of META_DISCLOSURE_PATTERNS) {
    for (const tag of metas) {
      const value = rule.match(tag.raw);
      if (!value) continue;
      findings.push(createFinding({
        category: 'information-disclosure',
        title: rule.title,
        severity: rule.severity || 'low',
        confidence: 'high',
        url: pageUrl,
        evidence: rule.getEvidence(value),
        recommendation: rule.recommendation,
      }));
      break; // one per rule is enough
    }
  }

  return findings;
}

/**
 * Detects internal hostname leaks from DNS prefetch tags.
 * @param {string} html
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export function detectDnsPrefetchLeakage(html, pageUrl) {
  if (!html) return [];
  const findings = [];
  const internalHostnames = new Set();

  for (const tag of findTags(html, ['link'])) {
    if (!(getAttr(tag.raw, 'rel') || '').toLowerCase().split(/\s+/).includes('dns-prefetch')) continue;
    const href = getAttr(tag.raw, 'href');
    const host = (href || '').trim().replace(/^(https?:)?\/\//i, '').split(/[/?#:]/)[0];
    if (INTERNAL_HOSTNAME_PATTERN.test(host)) {
      internalHostnames.add(href.substring(0, 120));
    }
  }

  if (internalHostnames.size > 0) {
    findings.push(createFinding({
      category: 'information-disclosure',
      title: 'Internal Hostname Leaked via DNS Prefetch',
      severity: 'low',
      confidence: 'high',
      url: pageUrl,
      evidence: `DNS prefetch hints reveal potentially internal hostnames: ${[...internalHostnames].join(', ')}`,
      recommendation: 'Review dns-prefetch link tags and remove references to internal infrastructure hostnames.',
    }));
  }

  return findings;
}
