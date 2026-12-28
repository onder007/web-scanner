// src/security/sensitiveResourceDetector.js
// Detects sensitive or suspicious paths in links discovered on the page.
// detectSensitiveResources does no brute force or path guessing, it only analyzes links and
// resources already on the page. detectBrokenLinkHijacking sends HEAD requests to external scripts.

import { isPrivateTarget } from '../scan/links.js';
import { createFinding } from './findingsModel.js';

/**
 * Sensitive resource category definitions.
 * For each category: pattern (regex), title, severity, recommendation
 */
const SENSITIVE_PATTERNS = [
  {
    patterns: [/\/\.env(\b|$)/i, /\/\.env\./i],
    title: 'Potential Environment File Exposed',
    severity: 'high',
    confidence: 'medium',
    recommendation: 'Ensure .env files are not publicly accessible. Add them to .gitignore and configure your web server to deny access.',
  },
  {
    patterns: [/\/\.git\//i, /\/\.git$/i],
    title: 'Potential Git Repository Exposed',
    severity: 'high',
    confidence: 'medium',
    recommendation: 'Restrict access to .git directory via server configuration. Exposed git repositories can leak source code and credentials.',
  },
  {
    patterns: [/\/admin(\/|$)/i, /\/administrator(\/|$)/i, /\/wp-admin(\/|$)/i, /\/phpmyadmin(\/|$)/i],
    title: 'Potential Admin Panel Detected',
    severity: 'info',
    confidence: 'low',
    recommendation: 'Verify that admin interfaces are properly protected with authentication and not exposed to unauthorized users.',
  },
  {
    patterns: [/\/backup(s)?(\/|$|\.|_)/i, /\/(db|database)[-_.]backup/i, /\.bak$/i, /\.backup$/i],
    title: 'Potential Backup File or Directory',
    severity: 'medium',
    confidence: 'medium',
    recommendation: 'Backup files should not be publicly accessible. Move them outside the web root or restrict access via server configuration.',
  },
  {
    patterns: [/\/config(\/|$|\.|_)/i, /\/settings(\/|$|\.|_)/i, /\/configuration(\/|$)/i],
    title: 'Potential Configuration Resource',
    severity: 'low',
    confidence: 'low',
    recommendation: 'Verify that configuration files and directories are not publicly accessible or contain sensitive information.',
  },
  {
    patterns: [/\/debug(\/|$|\.|_)/i, /\/trace(\/|$|\.|_)/i, /\/phpinfo/i, /\/__debug/i],
    title: 'Potential Debug Endpoint',
    severity: 'medium',
    confidence: 'medium',
    recommendation: 'Debug endpoints should be disabled in production. Exposed debug interfaces can reveal sensitive system information.',
  },
  {
    patterns: [/\/test(\/|$|\.|_)/i, /\/tests(\/|$)/i, /\/dev(\/|$)/i, /\/staging(\/|$)/i],
    title: 'Potential Test or Development Resource',
    severity: 'info',
    confidence: 'low',
    recommendation: 'Test and development resources should not be accessible in production environments.',
  },
  {
    patterns: [/\/api[-_\/]?(docs?|swagger|openapi|redoc)(\/|$)/i],
    title: 'Potential API Documentation Exposed',
    severity: 'info',
    confidence: 'medium',
    recommendation: 'API documentation may reveal endpoint structures and parameters. Consider restricting access if not intended to be public.',
  },
  {
    patterns: [/\.(sql|db|sqlite|mdb)((\?.*)?$)/i],
    title: 'Potential Database File Link',
    severity: 'high',
    confidence: 'medium',
    recommendation: 'Database files should never be publicly accessible. Immediately restrict access and verify the file is not downloadable.',
  },
  {
    patterns: [/\/logs?(\/|$|\.|_)/i, /\/error[-_]?log/i, /\/access[-_]?log/i],
    title: 'Potential Log File or Directory',
    severity: 'medium',
    confidence: 'medium',
    recommendation: 'Log files can contain sensitive information including user data, errors, and system details. Restrict public access.',
  },
];

/**
 * Analyzes the list of links and URLs found on the page.
 * @param {string[]} links - URLs discovered on the page (full or path)
 * @param {string} pageUrl - URL of the analyzed page
 * @param {string} origin - Scope: only links on this origin are analyzed
 * @returns {Object[]} findings
 */
export function detectSensitiveResources(links, pageUrl, origin) {
  if (!links || links.length === 0) return [];

  const findings = [];
  const reported = new Set(); // do not report the same URL + pattern combination again

  for (const link of links) {
    let pathname = link;
    let linkOrigin = null;

    try {
      const u = new URL(link, pageUrl);
      pathname = u.pathname + u.search;
      linkOrigin = u.origin;
    } catch { /* invalid URL: continue treating it as a path */ }

    // Do not analyze external resources (same-origin only)
    if (linkOrigin && origin && linkOrigin !== origin) continue;

    for (const def of SENSITIVE_PATTERNS) {
      const matched = def.patterns.some(p => p.test(pathname));
      if (!matched) continue;

      const dedupKey = `${def.title}::${pathname}`;
      if (reported.has(dedupKey)) continue;
      reported.add(dedupKey);

      findings.push(createFinding({
        category: 'sensitive-resource',
        title: def.title,
        severity: def.severity,
        confidence: def.confidence,
        url: link,
        evidence: `A link to a potentially sensitive resource was found on the page: ${pathname}`,
        recommendation: def.recommendation,
      }));
    }
  }

  return findings;
}

/**
 * Checks with a HEAD request whether external scripts are still reachable.
 * A script returning 404 is a broken reference. An unreachable host may be caused by an ad blocker,
 * a network filter or an expired domain. The DNS result cannot be read from fetch, so
 * no domain takeover claim is made, only information to verify.
 */
export async function detectBrokenLinkHijacking(scriptSrcs, pageUrl) {
  const findings = [];
  if (!scriptSrcs || scriptSrcs.length === 0) return findings;

  let pageOrigin;
  try { pageOrigin = new URL(pageUrl).origin; } catch { return findings; }

  // One script per external host, at most 10 hosts
  const byHost = new Map();
  for (const src of scriptSrcs) {
    try {
      const u = new URL(src);
      if (!u.protocol.startsWith('http') || u.origin === pageOrigin || byHost.has(u.host) || isPrivateTarget(u.href, pageUrl)) continue;
      byHost.set(u.host, u.href);
    } catch { /* invalid URL */ }
  }
  const targets = [...byHost.values()].slice(0, 10);

  const notFound = [];
  const unreachable = [];
  await Promise.all(targets.map(async (src) => {
    try {
      const response = await fetch(src, { method: 'HEAD', credentials: 'omit', signal: AbortSignal.timeout(4000) });
      if (response.status === 404) notFound.push(src);
    } catch {
      unreachable.push(new URL(src).host);
    }
  }));

  if (notFound.length > 0) {
    findings.push(createFinding({
      category: 'configuration',
      title: 'Broken External Script Reference (HTTP 404)',
      severity: 'low',
      confidence: 'medium',
      url: pageUrl,
      evidence: `External scripts returned 404 Not Found:\n${notFound.map(s => `  ${s.substring(0, 120)}`).join('\n')}`,
      recommendation: 'Remove or update the dead script references. If a script host or domain is no longer owned by the provider, someone else could register it and serve their own code to your visitors.',
    }));
  }

  if (unreachable.length > 0) {
    findings.push(createFinding({
      category: 'configuration',
      title: 'External Script Hosts Could Not Be Reached',
      severity: 'info',
      confidence: 'low',
      url: pageUrl,
      evidence: `These script hosts did not respond: ${unreachable.join(', ')}. This is often caused by an ad blocker, a network filter or a timeout.`,
      recommendation: 'Check these hosts without an ad blocker. If a domain no longer resolves (expired), remove the script reference, because anyone could register the domain and serve their own code.',
    }));
  }

  return findings;
}
