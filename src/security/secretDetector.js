import { createFinding } from './findingsModel.js';
import { limitText } from './htmlScan.js';

const SECRET_PATTERNS = [
  { name: 'AWS Access Key ID', regex: /\b(AKIA[0-9A-Z]{16})\b/g },
  { name: 'Stripe Secret Key', regex: /\b(sk_(test|live)_[0-9a-zA-Z]{24,34})\b/g },
  { name: 'Stripe Restricted Key', regex: /\b(rk_(test|live)_[0-9a-zA-Z]{24,34})\b/g },
  { name: 'Google API Key', regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g },
  { name: 'GitHub Personal Access Token', regex: /\b(ghp_[a-zA-Z0-9]{36})\b/g },
  { name: 'GitHub OAuth Access Token', regex: /\b(gho_[a-zA-Z0-9]{36})\b/g },
  { name: 'Slack Bot Token', regex: /\b(xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24})\b/g },
  { name: 'Slack Webhook', regex: /\b(https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8}\/B[a-zA-Z0-9_]{8}\/[a-zA-Z0-9_]{24})\b/g },
  { name: 'Mailchimp API Key', regex: /\b([0-9a-f]{32}-us[0-9]{1,2})\b/g },
  // Length bounded: an unbounded `+` caused backtracking (ReDoS) on attacker HTML
  { name: 'JSON Web Token (JWT)', regex: /\b(eyJ[a-zA-Z0-9_-]{5,300}\.eyJ[a-zA-Z0-9_-]{5,4000}\.[a-zA-Z0-9_-]{8,1400})\b/g }
];

// Do not copy the found value into the report or export: a short prefix and the length are enough
const maskSecret = (value) => `${value.substring(0, Math.min(8, Math.floor(value.length / 4)))}… (${value.length} chars)`;

/**
 * Looks for leaked secret tokens or keys in page content.
 * @param {string} htmlContent - Raw HTML of the page
 * @param {string} url - Scanned URL
 * @returns {Array} - Array of findings
 */
export function detectSecrets(htmlContent, url) {
  const findings = [];
  const html = limitText(htmlContent);
  if (!html) return findings;

  for (const pattern of SECRET_PATTERNS) {
    const matches = html.match(pattern.regex) || [];
    const uniqueMatches = [...new Set(matches)];

    if (uniqueMatches.length > 0) {
      const displayMatches = uniqueMatches.slice(0, 3).map(maskSecret);
      const isJwt = pattern.name.includes('JWT');
      const isGoogle = pattern.name.includes('Google API');
      
      // Google API keys and JWTs are often safely exposed in client side, so confidence/severity is lower.
      const severity = isJwt ? 'info' : (isGoogle ? 'low' : 'high');
      const confidence = (isJwt || isGoogle) ? 'low' : 'medium';

      findings.push(createFinding({
        category: 'sensitive-resource',
        title: `Potential Secret Leakage: ${pattern.name}`,
        severity,
        confidence,
        url: url,
        evidence: `Found ${uniqueMatches.length} instance(s) matching ${pattern.name} in the page source.\nExamples:\n- ${displayMatches.join('\n- ')}`,
        recommendation: `Verify if these tokens are meant to be public. If sensitive, rotate the tokens immediately and remove them from client-side code.`
      }));
    }
  }

  return findings;
}
