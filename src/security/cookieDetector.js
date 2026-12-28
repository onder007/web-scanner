// src/security/cookieDetector.js
// Cookie security analysis: pure function, testable
// IMPORTANT: cookie VALUES are never logged, stored or sent to the UI.

import { createFinding } from './findingsModel.js';

/**
 * Name patterns that indicate a session or auth cookie.
 * This list is only used to raise severity.
 */
const SESSION_COOKIE_PATTERNS = [
  /^sess/i, /^session/i, /^auth/i, /^token/i, /^jwt/i,
  /^sid/i, /^user/i, /^login/i, /^access/i, /^refresh/i,
  /^PHPSESSID/i, /^JSESSIONID/i, /^ASP\.NET_SessionId/i, /^connect\.sid/i,
];

// Whole names only, so user_token or user_lang_token can never match
const PREFERENCE_COOKIE = /^user[-_]?(lang|language|locale|theme|timezone|tz|currency|country)$/i;

function isSessionLikeCookie(name) {
  return !PREFERENCE_COOKIE.test(name) && SESSION_COOKIE_PATTERNS.some(p => p.test(name));
}

/**
 * Parses Set-Cookie header strings.
 * @param {string[]} setCookieHeaders - Set-Cookie header values (there can be several)
 * @returns {Object[]} parsed cookie list (name, secure, httpOnly, sameSite)
 */
function parseCookies(setCookieHeaders) {
  return setCookieHeaders.map(header => {
    const parts = header.split(';').map(p => p.trim());
    // First part: name=value. Only the name is taken, not the value
    const nameRaw = parts[0] || '';
    const eqIdx = nameRaw.indexOf('=');
    const name = eqIdx >= 0 ? nameRaw.substring(0, eqIdx).trim() : nameRaw.trim();
    // The VALUE is never stored
    const flags = parts.slice(1).map(p => p.toLowerCase());

    const secure = flags.some(f => f === 'secure');
    const httpOnly = flags.some(f => f === 'httponly');

    // If unspecified, Chrome applies Lax while Firefox and Safari may not
    let sameSite = 'unspecified';
    const sameFlag = flags.find(f => f.startsWith('samesite='));
    if (sameFlag) {
      sameSite = sameFlag.split('=')[1]?.trim() || 'unspecified';
    }

    return { name, secure, httpOnly, sameSite };
  });
}

/**
 * Analyzes the cookie list and returns findings.
 * @param {string[]} setCookieHeaders - Set-Cookie header strings of the response
 * @param {string} pageUrl
 * @param {boolean} isHttps - Is the page on HTTPS?
 * @returns {Object[]} findings
 */
export function analyzeCookies(setCookieHeaders, pageUrl, isHttps) {
  if (!setCookieHeaders || setCookieHeaders.length === 0) return [];

  const cookies = parseCookies(setCookieHeaders);
  const findings = [];

  for (const cookie of cookies) {
    if (!cookie.name) continue;

    const isSession = isSessionLikeCookie(cookie.name);

    // Secure flag
    if (!cookie.secure && isHttps) {
      findings.push(createFinding({
        category: 'cookies',
        title: 'Cookie Missing Secure Flag',
        severity: isSession ? 'medium' : 'low',
        confidence: 'high',
        url: pageUrl,
        cookieName: cookie.name,
        evidence: `Cookie "${cookie.name}" is missing the Secure flag. It can be transmitted over unencrypted HTTP connections.${isSession ? ' This appears to be a session/auth cookie.' : ''}`,
        recommendation: 'Add the Secure flag to ensure the cookie is only sent over HTTPS connections.',
      }));
    }

    // HttpOnly flag
    if (!cookie.httpOnly) {
      findings.push(createFinding({
        category: 'cookies',
        title: 'Cookie Missing HttpOnly Flag',
        severity: isSession ? 'medium' : 'low',
        confidence: 'high',
        url: pageUrl,
        cookieName: cookie.name,
        evidence: `Cookie "${cookie.name}" is missing the HttpOnly flag. It can be accessed by JavaScript, increasing XSS risk.${isSession ? ' This appears to be a session/auth cookie.' : ''}`,
        recommendation: 'Add the HttpOnly flag to prevent JavaScript access to the cookie.',
      }));
    }

    // SameSite flag
    if (cookie.sameSite === 'none' || cookie.sameSite === 'unspecified') {
      const isNone = cookie.sameSite === 'none';
      findings.push(createFinding({
        category: 'cookies',
        title: 'Cookie Missing or Weak SameSite Attribute',
        severity: isNone && isSession ? 'medium' : 'low',
        confidence: 'high',
        url: pageUrl,
        cookieName: cookie.name,
        evidence: isNone
          ? `Cookie "${cookie.name}" is set with SameSite=None, so browsers send it on cross-site requests, which can enable cross-site request forgery.`
          : `Cookie "${cookie.name}" has no SameSite attribute. Chrome treats it as Lax, but other browsers may send it on cross-site requests.`,
        recommendation: 'Set SameSite=Lax (recommended) or SameSite=Strict to prevent CSRF attacks.',
      }));
    }
  }

  // With no issues, a single "passed" row (only on HTTPS, since Secure is not checked on HTTP pages)
  const named = cookies.filter(c => c.name).length;
  if (findings.length === 0 && named > 0 && isHttps) {
    findings.push(createFinding({
      kind: 'pass',
      category: 'cookies',
      title: 'Cookie Security Flags Set',
      severity: 'info',
      confidence: 'high',
      url: pageUrl,
      evidence: `${named} cookie${named > 1 ? 's' : ''} checked: all use Secure, HttpOnly and SameSite.`,
      recommendation: '',
    }));
  }

  return findings;
}

/**
 * Returns a cookie summary (for the UI). Values are not included.
 * @param {string[]} setCookieHeaders
 * @param {boolean} isHttps
 * @returns {Object[]} [{ name, secure, httpOnly, sameSite, isSession }]
 */
export function getCookieSummary(setCookieHeaders, isHttps) {
  if (!setCookieHeaders || setCookieHeaders.length === 0) return [];
  const cookies = parseCookies(setCookieHeaders);
  return cookies
    .filter(c => c.name)
    .map(c => ({
      name: c.name,
      secure: c.secure,
      httpOnly: c.httpOnly,
      sameSite: c.sameSite,
      isSession: isSessionLikeCookie(c.name),
    }));
}
