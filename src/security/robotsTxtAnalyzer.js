// src/security/robotsTxtAnalyzer.js
// Fetches and analyzes the robots.txt and security.txt files.

import { readText } from '../scan/readText.js';
import { createFinding } from './findingsModel.js';

// Sensitive looking paths listed in robots.txt. Being listed does not mean
// they are accessible, so findings are at most 'low'. Patterns are anchored to a whole path segment
// (`/install.php` matches, `/environment` and `/dbx` do not).
const SEG_END = '(?=[/.?*$#]|$)';
const seg = (names) => new RegExp(`(?:^|/)(?:${names})${SEG_END}`, 'i');
const SENSITIVE_PATH_PATTERNS = [
  { pattern: seg('\\.git|\\.svn|\\.env|\\.htaccess|\\.htpasswd|web\\.config'), category: 'Sensitive File', severity: 'low' },
  { pattern: seg('backups?|bak|dump|sql|db|database'), category: 'Backup/Database', severity: 'low' },
  { pattern: seg('config|configuration|setup|install|env'), category: 'Configuration', severity: 'low' },
  { pattern: seg('phpinfo|info\\.php|php-info'), category: 'PHP Info Page', severity: 'low' },
  { pattern: seg('admin|administrator|wp-admin|panel|controlpanel|cpanel|backend'), category: 'Admin Panel', severity: 'info' },
  { pattern: seg('staging|dev|development|debug'), category: 'Development Environment', severity: 'info' },
  { pattern: seg('private|secret|hidden|internal|restricted'), category: 'Restricted Area', severity: 'info' },
];

/**
 * Fetches and analyzes robots.txt.
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export async function analyzeRobotsTxt(pageUrl) {
  const findings = [];

  let origin;
  try { origin = new URL(pageUrl).origin; } catch { return findings; }

  const robotsUrl = `${origin}/robots.txt`;
  let robotsContent = '';

  try {
    const response = await fetch(robotsUrl, {
      method: 'GET',
      credentials: 'omit',
      redirect: 'follow',
      signal: AbortSignal.timeout(5000),
    });

    if (!response.ok) {
      // no robots.txt: this is information
      findings.push(createFinding({
        category: 'configuration',
        title: 'No robots.txt Found',
        severity: 'info',
        confidence: 'high',
        url: robotsUrl,
        evidence: `HTTP ${response.status}: robots.txt not found at ${robotsUrl}`,
        recommendation: 'Consider creating a robots.txt file to control crawler access. This itself is not a security issue.',
      }));
      return findings;
    }

    robotsContent = (await readText(response, 100000)).text;
  } catch (err) {
    return findings; // fetch error: skip
  }

  // ── Parse robots.txt ─────────────────────────────────────────────────────
  const lines = robotsContent.split('\n').map(l => l.trim());
  const disallowedPaths = [];
  const allowedPaths = [];
  const sitemapUrls = [];

  for (const line of lines) {
    if (line.toLowerCase().startsWith('disallow:')) {
      const path = line.slice(9).trim().split('#')[0].trim().slice(0, 200);
      if (path) disallowedPaths.push(path);
    } else if (line.toLowerCase().startsWith('allow:')) {
      const path = line.slice(6).trim().split('#')[0].trim();
      if (path) allowedPaths.push(path);
    } else if (line.toLowerCase().startsWith('sitemap:')) {
      const url = line.slice(8).trim();
      if (url) sitemapUrls.push(url);
    }
  }

  // ── Sensitive path detection ─────────────────────────────────────────────
  const sensitiveFound = new Map(); // category → [paths]

  for (const disallowed of disallowedPaths) {
    if (disallowed === '/' || disallowed === '*') continue; // disallowing the whole site is normal

    for (const rule of SENSITIVE_PATH_PATTERNS) {
      if (rule.pattern.test(disallowed)) {
        if (!sensitiveFound.has(rule.category)) {
          sensitiveFound.set(rule.category, []);
        }
        sensitiveFound.get(rule.category).push(disallowed);
        break;
      }
    }
  }

  // One finding per sensitive category
  for (const [category, paths] of sensitiveFound) {
    const rule = SENSITIVE_PATH_PATTERNS.find(r => r.category === category);
    const shown = paths.slice(0, 10).map(p => `  Disallow: ${p}`).join('\n');
    findings.push(createFinding({
      category: 'configuration',
      title: `Sensitive Path Disclosed in robots.txt: ${category}`,
      severity: rule.severity,
      confidence: 'medium',
      url: robotsUrl,
      evidence: `robots.txt lists these paths:\n${shown}${paths.length > 10 ? `\n  ...and ${paths.length - 10} more` : ''}\nListing a path does not mean it is accessible. It only tells crawlers to skip it, and anyone can read robots.txt.`,
      recommendation: 'Do not rely on robots.txt to hide paths. Protect sensitive paths with authentication, and remove entries that do not need to be listed.',
    }));
  }

  // ── General robots.txt finding (info) ───────────────────────────────────
  if (disallowedPaths.length > 0 && sensitiveFound.size === 0) {
    findings.push(createFinding({
      kind: 'pass',
      category: 'configuration',
      title: 'robots.txt Found — No Sensitive Paths Detected',
      severity: 'info',
      confidence: 'high',
      url: robotsUrl,
      evidence: `robots.txt found with ${disallowedPaths.length} Disallow rule(s). No obviously sensitive paths detected.`,
      recommendation: 'Review robots.txt periodically to ensure it does not inadvertently reveal sensitive application paths.',
    }));
  }

  return findings;
}

/**
 * Checks the /.well-known/security.txt file.
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export async function checkSecurityTxt(pageUrl) {
  const findings = [];

  let origin;
  try { origin = new URL(pageUrl).origin; } catch { return findings; }

  const securityTxtUrl = `${origin}/.well-known/security.txt`;

  try {
    const response = await fetch(securityTxtUrl, {
      method: 'GET',
      credentials: 'omit',
      redirect: 'follow',
      signal: AbortSignal.timeout(5000),
    });

    // Sites that answer every path with 200 HTML have no security.txt; a real one has a Contact: line (RFC 9116)
    const body = response.ok ? (await readText(response, 100000)).text : '';
    if (!/^\s*</.test(body) && /^contact\s*:/im.test(body)) {
      findings.push(createFinding({
        kind: 'pass',
        category: 'configuration',
        title: 'security.txt Found',
        severity: 'info',
        confidence: 'high',
        url: securityTxtUrl,
        evidence: 'A security.txt file exists at the standard location. This indicates the organization has a vulnerability disclosure process.',
        recommendation: 'Good practice! Ensure security.txt contains current contact information and is kept up to date.',
      }));
    } else {
      findings.push(createFinding({
        category: 'configuration',
        title: 'No security.txt Found',
        severity: 'info',
        confidence: 'high',
        url: securityTxtUrl,
        evidence: 'No security.txt file found at /.well-known/security.txt. RFC 9116 recommends organizations publish a security.txt to provide vulnerability disclosure information.',
        recommendation: 'Consider creating a security.txt file at /.well-known/security.txt with contact information for reporting security vulnerabilities. See https://securitytxt.org',
      }));
    }
  } catch { /* network error */ }

  return findings;
}

/**
 * HTTP to HTTPS redirect check.
 * @param {string} pageUrl
 * @returns {Object[]}
 */
export async function checkHttpToHttpsRedirect(pageUrl) {
  const findings = [];

  let parsedUrl;
  try { parsedUrl = new URL(pageUrl); } catch { return findings; }

  if (parsedUrl.protocol !== 'https:') return findings; // already HTTP, already flagged

  // Root path only: the page path (it may hold a token or id) is not sent over unencrypted HTTP
  const httpUrl = `http://${parsedUrl.host}/`;

  try {
    const response = await fetch(httpUrl, {
      method: 'HEAD',
      credentials: 'omit',
      redirect: 'follow', // 'manual' hides the target, so an http -> http redirect would look like a pass
      signal: AbortSignal.timeout(5000)
    });

    if (response.url.startsWith('https://')) {
      // Redirects: good
      findings.push(createFinding({
        kind: 'pass',
        category: 'https',
        title: 'HTTP to HTTPS Redirect Configured',
        severity: 'info',
        confidence: 'medium',
        url: httpUrl,
        evidence: 'The HTTP version of the site redirects to HTTPS. This is a good security practice.',
        recommendation: 'Ensure the redirect is a 301 (permanent) redirect and that HSTS is configured.',
      }));
    } else if (response.status === 200) {
      // Works over HTTP: no redirect
      findings.push(createFinding({
        category: 'https',
        title: 'HTTP Version Accessible — No Redirect to HTTPS',
        severity: 'medium',
        confidence: 'medium',
        url: httpUrl,
        evidence: 'The HTTP version of this site is accessible without redirecting to HTTPS. Users connecting over HTTP will not be automatically protected.',
        recommendation: 'Configure a permanent 301 redirect from HTTP to HTTPS at the web server level. Additionally, implement HSTS.',
      }));
    }
  } catch { /* network error or opaque redirect */ }

  return findings;
}
