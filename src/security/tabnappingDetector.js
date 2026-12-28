// src/security/tabnappingDetector.js
// Missing rel="noopener noreferrer" on target="_blank" links: Reverse Tabnapping.

import { createFinding } from './findingsModel.js';
import { findTags, getAttr } from './htmlScan.js';

/**
 * Analyzes target="_blank" links in HTML.
 * @param {string} html
 * @param {string} pageUrl
 * @param {string} pageOrigin
 * @returns {Object[]}
 */
export function detectTabnapping(html, pageUrl, pageOrigin) {
  if (!html) return [];

  const vulnerable = [];
  const externalVulnerable = [];

  for (const tag of findTags(html, ['a'])) {
    if ((getAttr(tag.raw, 'target') || '').toLowerCase() !== '_blank') continue;
    const href = getAttr(tag.raw, 'href');
    const rel = (getAttr(tag.raw, 'rel') || '').toLowerCase();

    // noopener and noreferrer check (noreferrer implies noopener)
    if (rel.includes('noopener') || rel.includes('noreferrer')) continue;

    // Check whether it is external
    let isExternal = false;
    if (href) {
      try {
        isExternal = new URL(href, pageUrl).origin !== pageOrigin;
      } catch { /* relative link */ }
    }
    if (isExternal) {
      externalVulnerable.push(href);
    } else {
      vulnerable.push(href || '#');
    }
  }

  const findings = [];
  const total = externalVulnerable.length + vulnerable.length;

  if (total === 0) return findings;

  // Outbound links are more critical
  if (externalVulnerable.length > 0) {
    findings.push(createFinding({
      category: 'tabnapping',
      title: `Reverse Tabnapping Risk: ${externalVulnerable.length} External Link${externalVulnerable.length > 1 ? 's' : ''} Missing rel="noopener"`,
      severity: 'info', // current browsers apply noopener to target="_blank" by default
      confidence: 'high',
      url: pageUrl,
      evidence: `${externalVulnerable.length} external link(s) use target="_blank" without rel="noopener". Current browsers apply noopener by default, but older browsers let the opened page use window.opener to redirect the original tab.\nSample links:\n${externalVulnerable.slice(0, 5).map(u => `  ${u?.substring(0, 80)}`).join('\n')}`,
      recommendation: 'Add rel="noopener noreferrer" to target="_blank" links that point to other sites.',
    }));
  }

  if (vulnerable.length > 0) {
    findings.push(createFinding({
      category: 'tabnapping',
      title: `${vulnerable.length} Same-Origin Link${vulnerable.length > 1 ? 's' : ''} Missing rel="noopener"`,
      severity: 'info',
      confidence: 'medium',
      url: pageUrl,
      evidence: `${vulnerable.length} same-origin link(s) use target="_blank" without rel="noopener". Lower risk for same-origin, but best practice is to always add noopener.`,
      recommendation: 'As a best practice, add rel="noopener" to all target="_blank" links regardless of origin.',
    }));
  }

  return findings;
}
