// src/security/findingsModel.js
// Shared Finding data model: all security detectors use this format

let _findingCounter = 0;

/**
 * Creates a new security finding.
 * @param {Object} opts
 * @param {string} opts.category - 'headers' | 'cookies' | 'https' | 'mixed-content' | 'sql-injection-risk' | 'xss-risk' | 'sensitive-resource' | 'configuration' | 'input'
 * @param {string} opts.title
 * @param {string} opts.severity - 'critical' | 'high' | 'medium' | 'low' | 'info'
 * @param {string} opts.confidence - 'high' | 'medium' | 'low'
 * @param {string} opts.url
 * @param {string} opts.evidence
 * @param {string} opts.recommendation
 * @param {string} [opts.parameter]
 * @param {string} [opts.method]
 * @param {string} [opts.header]
 * @param {string} [opts.cookieName]
 * @param {string} [opts.kind] - 'pass' for a check that passed; otherwise derived from severity + confidence
 * @returns {Object} finding
 */
export function createFinding(opts) {
  _findingCounter++;
  return {
    id: `sec-${Date.now()}-${_findingCounter}`,
    kind: kindOf(opts),
    category: opts.category,
    title: opts.title,
    severity: opts.severity,
    confidence: opts.confidence || 'medium',
    url: opts.url || '',
    evidence: opts.evidence || '',
    recommendation: opts.recommendation || '',
    parameter: opts.parameter || null,
    method: opts.method || null,
    header: opts.header || null,
    cookieName: opts.cookieName || null,
    timestamp: new Date().toISOString(),
  };
}

/**
 * issue: critical/high/medium/low with confidence high or medium (counts in grade and summary)
 * note: info, or a low-confidence heuristic
 * pass: a check that passed (set explicitly by the detector)
 * For old records without `kind` it is derived from severity + confidence.
 */
export function kindOf(f) {
  if (f.kind) return f.kind;
  return f.severity === 'info' || f.confidence === 'low' ? 'note' : 'issue';
}

/**
 * Sorts findings by severity, then confidence.
 */
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const CONFIDENCE_ORDER = { high: 0, medium: 1, low: 2 };

export function sortFindings(findings) {
  return [...findings].sort((a, b) =>
    (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99)
    || (CONFIDENCE_ORDER[a.confidence] ?? 99) - (CONFIDENCE_ORDER[b.confidence] ?? 99)
  );
}

/**
 * Computes the finding summary. Severity counters count only issues.
 * total and info are kept for the old UI: total = all findings, info = notes with info severity.
 */
export function summarizeFindings(findings) {
  const issues = findings.filter(f => kindOf(f) === 'issue');
  const notes = findings.filter(f => kindOf(f) === 'note');
  return {
    critical: issues.filter(f => f.severity === 'critical').length,
    high: issues.filter(f => f.severity === 'high').length,
    medium: issues.filter(f => f.severity === 'medium').length,
    low: issues.filter(f => f.severity === 'low').length,
    info: notes.filter(f => f.severity === 'info').length,
    issues: issues.length,
    notes: notes.length,
    passed: findings.filter(f => kindOf(f) === 'pass').length,
    total: findings.length,
  };
}

/**
 * Cleans sensitive fields for export.
 */
export function sanitizeFindingForExport(finding) {
  const { id, timestamp, ...safe } = finding;
  // cookieName is already the cookie name, not its value: safe
  // filter password fields
  return safe;
}
