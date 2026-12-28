// src/security/clientStorageDetector.js
// Inspects the localStorage and sessionStorage keys and values collected by the content script
// to detect JWT tokens, plain text passwords and session keys.

import { createFinding } from './findingsModel.js';

// JWT (JSON Web Token) Regex
// Third part is optional: the content script cuts long values at 500 characters
const JWT_REGEX = /^[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+(?:\.[A-Za-z0-9_+/=-]*)?$/;

const SENSITIVE_KEY_PATTERNS = [
  /secret/i,
  /auth[-_]?token/i,
  /access[-_]?token/i,
  /refresh[-_]?token/i,
  /bearer/i,
  /api[-_]?key/i,
  /credit[-_]?card/i,
  /session[-_]?id/i
];

const PASSWORD_KEY = /password|passwd/i;
// Keys that hold a UI preference about passwords, not a password (rememberPassword, passwordStrength...)
const PASSWORD_UI_KEY = /hint|strength|remember|show|reset|recover|forgot|policy|visib|expir|length|toggle|changed|required|rule|(?<![a-z])(?:min|max)/i;

// Does the value look like a credential? (not a boolean, number, JSON config or very short value)
function looksLikeCredential(val) {
  const v = val.trim();
  if (v.length < 6 || /\s/.test(v)) return false;
  if (/^(true|false|null|undefined|on|off|yes|no)$/i.test(v)) return false;
  if (/^-?\d+(\.\d+)?$/.test(v)) return false;
  return !(v.startsWith('{') || v.startsWith('['));
}

/**
 * Analyzes client side storage data.
 * Values are not copied into findings: evidence holds only the key name and the value length.
 * @param {Object} storageData - { localStorage: Record<string, string>, sessionStorage: Record<string, string> }
 * @param {string} pageUrl - URL of the target page
 * @returns {Object[]} findings
 */
export function analyzeClientStorage(storageData, pageUrl) {
  const findings = [];
  if (!storageData) return findings;

  const { localStorage = {}, sessionStorage = {} } = storageData;

  const checkEntries = (entries, storageType) => {
    for (const [rawKey, val] of Object.entries(entries)) {
      if (!val || typeof val !== 'string') continue;
      const key = rawKey.substring(0, 80);
      const isJwt = val.startsWith('eyJ') && JWT_REGEX.test(val) && val.length > 50;

      // 1. JWT token detection
      if (isJwt) {
        findings.push(createFinding({
          category: 'storage',
          title: `Sensitive JWT Token Stored in ${storageType}`,
          severity: 'medium',
          confidence: 'high',
          url: pageUrl,
          evidence: `Key "${key}" in ${storageType} holds a JSON Web Token (${val.length} chars, value not copied). Any script running on the page, including injected XSS code, can read it.`,
          recommendation: 'Prefer HttpOnly; Secure; SameSite cookies for session tokens so page scripts cannot read them. If tokens must stay in Web Storage, keep them short-lived and enforce a strict CSP.'
        }));
        continue;
      }

      // 2. Plain text password: key name and value shape must both be evidence
      if (PASSWORD_KEY.test(key)) {
        // camelCase -> words, so "min" matches in passwordMin but not in adminPassword
        const words = key.replace(/([a-z\d])([A-Z])/g, '$1_$2');
        if (!PASSWORD_UI_KEY.test(words) && looksLikeCredential(val)) {
          findings.push(createFinding({
            category: 'storage',
            title: `Possible Plaintext Password in ${storageType}`,
            severity: 'high',
            confidence: 'medium',
            url: pageUrl,
            evidence: `Key "${key}" in ${storageType} holds a string value (${val.length} chars, value not copied). The key name suggests a stored password.`,
            recommendation: 'Never store user passwords in browser storage. Keep only short-lived tokens, and clear them on logout.'
          }));
        }
        continue;
      }

      // 3. Sensitive token or key names (not JWT)
      if (SENSITIVE_KEY_PATTERNS.some(p => p.test(key))) {
        findings.push(createFinding({
          category: 'storage',
          title: `Sensitive Authentication Key in ${storageType}`,
          severity: 'low',
          confidence: 'medium',
          url: pageUrl,
          evidence: `Key "${key}" in ${storageType} may hold authentication data (${val.length} chars, value not copied).`,
          recommendation: 'Review what is kept in Web Storage. Keep credentials and long-lived keys out of it; any script on the page can read it.'
        }));
      }
    }
  };

  checkEntries(localStorage, 'localStorage');
  checkEntries(sessionStorage, 'sessionStorage');

  return findings;
}
