import { createFinding } from './findingsModel.js';
import { limitText } from './htmlScan.js';

// Text parts that must appear in order (lowercase). The indexOf chain runs in linear time.
// Regexes with `[\s\S]*` caused backtracking (ReDoS) on attacker HTML.
function inOrder(text, parts) {
  let i = 0;
  for (const part of parts) {
    i = text.indexOf(part, i);
    if (i < 0) return false;
    i += part.length;
  }
  return true;
}

// No unbounded `.*` in the regexes: every quantifier is bounded and stops at `<` or end of line
const ERROR_SIGNATURES = [
  { name: 'SQL Syntax Error (MySQL)', severity: 'high', test: (t) => t.includes('you have an error in your sql syntax; check the manual that corresponds to your mysql') },
  { name: 'SQL Error (PostgreSQL)', severity: 'high', test: (t) => t.includes('postgresql query failed: error:') },
  { name: 'SQL Error (SQL Server)', severity: 'high', test: (t) => t.includes('unclosed quotation mark after the character string') },
  { name: 'PHP Error (Warning/Fatal)', severity: 'medium', test: (t) => /<b>(?:warning|fatal error|notice|parse error|deprecated)<\/b>:[^<\n]{0,300} in <b>[^<\n]{0,300}<\/b> on line <b>\d{1,7}<\/b>/.test(t) },
  { name: 'Python/Django Debug Trace', severity: 'medium', test: (t) => inOrder(t, ['django version:', 'exception type:', 'exception value:']) },
  { name: 'Laravel Ignition Debug Page', severity: 'medium', test: (t) => inOrder(t, ['<title>error', 'facade', 'ignition']) },
  { name: 'Java Stack Trace', severity: 'medium', test: (t) => /exception in thread "[^"\n]{0,200}" java\.[\w.$]{0,200}exception:/.test(t) },
  { name: 'ASP.NET Error Trace', severity: 'medium', test: (t) => t.includes("server error in '/' application") }
];

/**
 * Looks for leaked database or application error traces in the response body (HTML).
 * @param {string} htmlContent - Raw HTML of the page
 * @param {string} url - Scanned URL
 * @returns {Array}
 */
export function detectErrorTraces(htmlContent, url) {
  const findings = [];
  const text = limitText(htmlContent).toLowerCase();
  if (!text) return findings;

  for (const sig of ERROR_SIGNATURES) {
    if (sig.test(text)) {
      findings.push(createFinding({
        category: 'information-disclosure',
        title: `Error Trace Leakage: ${sig.name}`,
        severity: sig.severity, // higher for SQL errors because they reveal query structure
        confidence: 'high',
        url: url,
        evidence: `Detected an error trace matching "${sig.name}" in the HTTP response body. This indicates the server is exposing internal application errors to users.`,
        recommendation: `Disable verbose error reporting in production. Configure the application to log errors internally and display generic error pages to users.`
      }));
    }
  }

  return findings;
}
