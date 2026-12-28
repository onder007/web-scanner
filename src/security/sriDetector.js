// src/security/sriDetector.js
// Detects missing Subresource Integrity (SRI).
// Checks the integrity attribute on externally loaded JS and CSS files.

import { createFinding } from './findingsModel.js';
import { findTags, getAttr } from './htmlScan.js';

// Known trusted CDNs: missing SRI on these is higher risk
const HIGH_RISK_CDNS = [
  'cdn.jsdelivr.net', 'cdnjs.cloudflare.com', 'unpkg.com',
  'code.jquery.com', 'maxcdn.bootstrapcdn.com', 'stackpath.bootstrapcdn.com',
  'ajax.googleapis.com', 'ajax.microsoft.com',
];

/**
 * Analyzes external script and link tags in HTML for SRI.
 * @param {string} html
 * @param {string} pageUrl
 * @param {string} pageOrigin
 * @returns {Object[]}
 */
export function detectMissingSri(html, pageUrl, pageOrigin) {
  if (!html || !pageOrigin) return [];
  const findings = [];

  const violations = [];

  for (const tag of findTags(html, ['script', 'link'])) {
    let type;
    let url;
    if (tag.name === 'script') {
      type = 'script';
      url = getAttr(tag.raw, 'src');
    } else {
      const rel = (getAttr(tag.raw, 'rel') || '').toLowerCase().split(/\s+/);
      if (!rel.includes('stylesheet')) continue;
      type = 'stylesheet';
      url = getAttr(tag.raw, 'href');
    }
    if (!url || url.startsWith('data:') || url.startsWith('javascript:')) continue;

    let resolvedOrigin;
    try { resolvedOrigin = new URL(url, pageUrl).origin; } catch { continue; }
    if (resolvedOrigin === pageOrigin) continue; // same-origin, SRI not needed

    if (!getAttr(tag.raw, 'integrity')) {
      const isHighRisk = HIGH_RISK_CDNS.some(cdn => url.includes(cdn));
      violations.push({ type, url, isHighRisk });
    }
  }

  if (violations.length === 0) return findings;

  const highRisk = violations.filter(v => v.isHighRisk);
  const normalRisk = violations.filter(v => !v.isHighRisk);

  // Separate finding for high risk CDNs
  if (highRisk.length > 0) {
    findings.push(createFinding({
      category: 'sri',
      title: `Missing Subresource Integrity on ${highRisk.length} CDN Resource${highRisk.length > 1 ? 's' : ''}`,
      severity: 'medium',
      confidence: 'high',
      url: pageUrl,
      evidence: `${highRisk.length} external resource(s) from known CDNs lack integrity attributes:\n${highRisk.slice(0, 5).map(v => `  [${v.type}] ${v.url.substring(0, 80)}`).join('\n')}${highRisk.length > 5 ? `\n  ...and ${highRisk.length - 5} more` : ''}`,
      recommendation: 'Add integrity and crossorigin attributes to external scripts and stylesheets. Use https://www.srihash.org to generate integrity hashes.',
    }));
  }

  // For other external resources
  if (normalRisk.length > 0) {
    findings.push(createFinding({
      category: 'sri',
      title: `Missing Subresource Integrity on ${normalRisk.length} External Resource${normalRisk.length > 1 ? 's' : ''}`,
      severity: 'low',
      confidence: 'high',
      url: pageUrl,
      evidence: `${normalRisk.length} external resource(s) lack SRI integrity attributes:\n${normalRisk.slice(0, 5).map(v => `  [${v.type}] ${v.url.substring(0, 80)}`).join('\n')}${normalRisk.length > 5 ? `\n  ...and ${normalRisk.length - 5} more` : ''}`,
      recommendation: 'Consider adding integrity attributes to external resources. This prevents execution of tampered files if the CDN is compromised.',
    }));
  }

  return findings;
}
