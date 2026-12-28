// src/security/complianceEngine.js
// Groups findings by area (transport, headers, cookies/storage, content, email) as a checklist
// and computes a letter grade. This is not a compliance or regulatory assessment.
// Only findings with kind === 'issue' count: notes and passed checks do not affect the grade.
// Without HTTPS, or if the HTTP address does not redirect to HTTPS, the grade is at most C.

import { kindOf } from './findingsModel.js';
import { getFindingCopy } from '../utils/findingCopy.js';

const AREAS = [
  { id: 'transport', label: 'Transport security', labelTr: 'Aktarım güvenliği' },
  { id: 'headers', label: 'Security headers', labelTr: 'Güvenlik başlıkları' },
  { id: 'storage', label: 'Cookies and storage', labelTr: 'Çerezler ve depolama' },
  { id: 'content', label: 'Content and scripts', labelTr: 'İçerik ve betikler' },
  { id: 'email', label: 'Email and DNS', labelTr: 'E-posta ve DNS' },
];

const GRADE_LABEL_TR = {
  'Incomplete Scan': 'Eksik Tarama',
  'Critical issue found': 'Kritik sorun bulundu',
  'Several high-severity issues': 'Birden fazla yüksek önemde sorun',
  'High-severity issue found': 'Yüksek önemde sorun var',
  'Medium-severity issues found': 'Orta önemde sorunlar var',
  'Only low-severity issues': 'Yalnızca düşük önemde sorunlar',
  'Several medium-severity issues': 'Birden fazla orta önemde sorun',
  'Several low-severity issues': 'Birden fazla düşük önemde sorun',
  'No issues found by these checks': 'Bu kontrollerde sorun bulunmadı',
  'Site is not served over HTTPS': 'Site HTTPS ile sunulmuyor',
  'HTTP does not redirect to HTTPS': 'HTTP adresi HTTPS\'e yönlenmiyor',
};

// Grade cap: with any of these findings the grade cannot go above C
const HTTPS_CAPS = {
  'HTTPS Not Enabled': {
    cappedBy: 'https',
    label: 'Site is not served over HTTPS',
    en: "without HTTPS the grade can't go above C. Start with: turn on HTTPS.",
    tr: "HTTPS olmadan not C'nin üstüne çıkamaz. İlk adım: HTTPS'i açın.",
  },
  'HTTP Version Accessible — No Redirect to HTTPS': {
    cappedBy: 'https-redirect',
    label: 'HTTP does not redirect to HTTPS',
    en: "without a redirect from HTTP to HTTPS the grade can't go above C. Start with: redirect http:// to https://.",
    tr: "HTTP'den HTTPS'e yönlendirme olmadan not C'nin üstüne çıkamaz. İlk adım: http:// adresini HTTPS'e yönlendirin.",
  },
};
const ABOVE_C = new Set(['A+', 'A', 'B']);

const SEVERITY_COLOR = { critical: '#ef4444', high: '#ef4444', medium: '#f59e0b', low: '#3b82f6' };
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const CONFIDENCE_RANK = { high: 2, medium: 1 };

function areaOf(f) {
  const cat = f.category || '';
  if (cat === 'https' || cat === 'mixed-content' || f.header === 'strict-transport-security'
    || (f.title || '').startsWith('Form Submits Over HTTP')) return 'transport';
  if (cat === 'headers' || cat === 'cors' || f.header) return 'headers';
  if (cat === 'cookies' || cat === 'storage') return 'storage';
  if (cat === 'email-security' || (f.url || '').startsWith('dns://')) return 'email';
  return 'content';
}

/**
 * Turns findings into an area checklist and a letter grade.
 * @param {Object[]} findings
 * @param {Object} stats - unused (the call signature is kept)
 * @returns {{
 *   areas: Array<{ id: string, label: string, labelTr: string, count: number, status: string, statusTr: string, color: string, issues: string[] }>,
 *   letterGrade: { grade: string, color: string, label: string, labelTr: string,
 *     cappedBy: 'https'|'https-redirect'|null, reason: { en: string, tr: string }, topIssueId: string|null },
 *   score: number
 * }}
 */
export function calculateCompliance(findings = [], stats = {}) {
  const scored = findings.filter(f => kindOf(f) === 'issue' && SEVERITY_RANK[f.severity]);

  const areas = AREAS.map(area => {
    const own = scored.filter(f => areaOf(f) === area.id);
    const worst = own.reduce((w, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[w] ? f.severity : w), 'low');
    const count = own.length;
    return {
      ...area,
      count,
      status: count === 0 ? 'No issues found' : `${count} issue${count > 1 ? 's' : ''}`,
      statusTr: count === 0 ? 'Sorun bulunmadı' : `${count} sorun`,
      color: count === 0 ? '#10b981' : SEVERITY_COLOR[worst],
      issues: [...new Set(own.map(f => f.title))],
    };
  });

  // ── Letter grade: info findings do not count ──────────────────────────────
  const count = (sev) => scored.filter(f => f.severity === sev).length;
  const criticalCount = count('critical');
  const highCount = count('high');
  const mediumCount = count('medium');
  const lowCount = count('low');

  let grade = 'A+';
  let gradeColor = '#10b981';
  let gradeLabel = 'No issues found by these checks';

  // If the page could not be fetched (no headers), most checks did not run: give no grade
  if (findings.some(f => f.title === 'Security Headers Could Not Be Inspected')) {
    grade = 'N/A';
    gradeColor = '#94a3b8';
    gradeLabel = 'Incomplete Scan';
  } else if (criticalCount > 0) {
    grade = 'F';
    gradeColor = '#ef4444';
    gradeLabel = 'Critical issue found';
  } else if (highCount >= 2) {
    grade = 'D';
    gradeColor = '#f97316';
    gradeLabel = 'Several high-severity issues';
  } else if (highCount === 1 || mediumCount >= 4) {
    grade = 'C';
    gradeColor = '#f59e0b';
    gradeLabel = highCount ? 'High-severity issue found' : 'Several medium-severity issues';
  } else if (mediumCount >= 1 || lowCount > 5) {
    grade = 'B';
    gradeColor = '#3b82f6';
    gradeLabel = mediumCount ? 'Medium-severity issues found' : 'Several low-severity issues';
  } else if (lowCount > 0) {
    grade = 'A';
    gradeColor = '#10b981';
    gradeLabel = 'Only low-severity issues';
  }

  // ── HTTPS cap ────────────────────────────────────────────────────────────
  const capFinding = scored.find(f => HTTPS_CAPS[f.title]);
  const cap = capFinding && HTTPS_CAPS[capFinding.title];
  const capped = Boolean(cap && ABOVE_C.has(grade));
  if (capped) {
    grade = 'C';
    gradeColor = '#f59e0b';
    gradeLabel = cap.label;
  }

  // Top issue: the finding that capped the grade, otherwise the first by severity then confidence
  const top = capped ? capFinding : [...scored].sort((a, b) =>
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
    || (CONFIDENCE_RANK[b.confidence] || 0) - (CONFIDENCE_RANK[a.confidence] || 0))[0] || null;

  let reason;
  if (grade === 'N/A') {
    reason = { en: "N/A: the page couldn't be checked, so no grade is given.", tr: 'N/A: sayfa kontrol edilemedi, not verilmedi.' };
  } else if (capped) {
    reason = { en: `C: ${cap.en}`, tr: `C: ${cap.tr}` };
  } else if (!top) {
    reason = { en: `${grade}: no issues found by these checks.`, tr: `${grade}: bu kontrollerde sorun bulunmadı.` };
  } else {
    const n = scored.length;
    reason = {
      en: `${grade}: ${n} issue${n > 1 ? 's' : ''} found. Most important: ${getFindingCopy(top, 'en').title}.`,
      tr: `${grade}: ${n} sorun bulundu. En önemlisi: ${getFindingCopy(top, 'tr').title}.`,
    };
  }

  // The 0-100 score is only for JSON and export. The screen shows the letter grade
  const score = Math.max(0, 100 - criticalCount * 25 - highCount * 15 - mediumCount * 5 - lowCount);

  return {
    areas,
    letterGrade: {
      grade,
      color: gradeColor,
      label: gradeLabel,
      labelTr: GRADE_LABEL_TR[gradeLabel],
      cappedBy: capped ? cap.cappedBy : null,
      reason,
      topIssueId: top ? top.id : null,
    },
    score,
  };
}
