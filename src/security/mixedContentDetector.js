// src/security/mixedContentDetector.js
// Detects HTTP resources on an HTTPS page: pure function, testable

import { createFinding } from './findingsModel.js';
import { findTags, getAttr } from './htmlScan.js';

/**
 * Maps a tag to its mixed content type: { active, label, attr } or null.
 * active: script/iframe/stylesheet → the browser blocks it and the page breaks
 * passive: img/audio/video/object → the browser upgrades to HTTPS or shows a warning
 * <link> counts only for rel types that actually load (canonical, alternate and profile do not).
 * <form action> is reported by formSecurityDetector.
 */
function classify(tag) {
  switch (tag.name) {
    case 'script': return { active: true, label: 'Script', attr: 'src' };
    case 'iframe': return { active: true, label: 'IFrame', attr: 'src' };
    case 'img': return { active: false, label: 'Image', attr: 'src' };
    case 'audio':
    case 'video':
    case 'source': return { active: false, label: 'Audio/Video', attr: 'src' };
    case 'object': return { active: false, label: 'Object', attr: 'data' };
    case 'link': {
      const rel = (getAttr(tag.raw, 'rel') || '').toLowerCase().split(/\s+/);
      if (rel.some(r => r === 'stylesheet' || r === 'preload' || r === 'modulepreload')) return { active: true, label: 'Stylesheet', attr: 'href' };
      if (rel.includes('icon')) return { active: false, label: 'Image', attr: 'href' };
      return null;
    }
    default: return null;
  }
}

/** Returns the HTTP resources in HTML as { active: [], passive: [] } (unique URLs). */
function findHttpResources(html) {
  const active = [];
  const passive = [];
  const seen = new Set();
  for (const tag of findTags(html, ['script', 'iframe', 'link', 'img', 'audio', 'video', 'source', 'object'])) {
    const kind = classify(tag);
    if (!kind) continue;
    const url = (getAttr(tag.raw, kind.attr) || '').trim();
    if (!url.toLowerCase().startsWith('http://') || seen.has(url)) continue;
    seen.add(url);
    (kind.active ? active : passive).push({ label: kind.label, url });
  }
  return { active, passive };
}

// Group resources of the same type into one finding (no separate finding per image)
function groupByLabel(resources) {
  const groups = new Map();
  for (const res of resources) {
    if (!groups.has(res.label)) groups.set(res.label, []);
    groups.get(res.label).push(res.url);
  }
  return groups;
}

const listUrls = (urls) => `${urls.slice(0, 5).map(u => `  ${u.substring(0, 120)}`).join('\n')}${urls.length > 5 ? `\n  ...and ${urls.length - 5} more` : ''}`;

/**
 * Analyzes HTML content and produces mixed content findings.
 * @param {string} html - Page HTML content
 * @param {string} pageUrl - Page URL (must be HTTPS)
 * @returns {{ findings: Object[], summary: Object }}
 */
export function detectMixedContent(html, pageUrl) {
  const findings = [];

  let isHttps = false;
  try {
    isHttps = new URL(pageUrl).protocol === 'https:';
  } catch { /* invalid URL */ }

  if (!isHttps) {
    // Mixed content makes no sense without HTTPS: add only the HTTPS finding
    return { findings: [], summary: { active: 0, passive: 0, total: 0 } };
  }

  const { active: activeResources, passive: passiveResources } = findHttpResources(html);

  // Active mixed content: more dangerous
  for (const [label, urls] of groupByLabel(activeResources)) {
    findings.push(createFinding({
      category: 'mixed-content',
      title: `Active Mixed Content: HTTP ${label}`,
      severity: 'medium',
      confidence: 'high',
      url: pageUrl,
      evidence: `${urls.length} HTTP ${label} resource(s) referenced on an HTTPS page:\n${listUrls(urls)}`,
      recommendation: 'Update all resource URLs to use HTTPS. Active mixed content (scripts, stylesheets, iframes) is blocked by modern browsers and poses a security risk.',
    }));
  }

  // Passive mixed content: less dangerous
  for (const [label, urls] of groupByLabel(passiveResources)) {
    findings.push(createFinding({
      category: 'mixed-content',
      title: `Passive Mixed Content: HTTP ${label}`,
      severity: 'low',
      confidence: 'high',
      url: pageUrl,
      evidence: `${urls.length} HTTP ${label} resource(s) referenced on an HTTPS page:\n${listUrls(urls)}`,
      recommendation: 'Update image and media URLs to HTTPS to avoid mixed content warnings.',
    }));
  }

  return {
    findings,
    summary: {
      active: activeResources.length,
      passive: passiveResources.length,
      total: activeResources.length + passiveResources.length,
      activeResources,
      passiveResources,
    },
  };
}
