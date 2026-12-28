// Shared view helpers for security findings (engine shapes: see src/security/findingsModel.js).
// Every screen imports areaOf from here, so areas have the same names everywhere.
import { kindOf } from '../security/findingsModel.js';

export const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
export const sevVar = (s) => (SEV_ORDER.includes(s) ? `--sev-${s}` : '--text-3');
export const tintVar = (s) => (SEV_ORDER.includes(s) ? `--tint-${s}` : '--raised');

// Area chips: HTTPS, Headers, Cookies, Info leak, Scripts (+ Forms, Email and DNS when present).
export const AREAS = ['https', 'headers', 'cookies', 'leak', 'scripts', 'forms', 'email'];
const AREA_BY_CATEGORY = {
  https: 'https',
  'mixed-content': 'https',
  headers: 'headers',
  cors: 'headers',
  cookies: 'cookies',
  storage: 'cookies',
  'information-disclosure': 'leak',
  'sensitive-resource': 'leak',
  configuration: 'leak',
  'form-security': 'forms',
  'email-security': 'email',
  sri: 'scripts',
  'xss-risk': 'scripts',
  tabnapping: 'scripts',
  'open-redirect': 'scripts',
  'sql-injection-risk': 'scripts',
};
/** i18n key: 'area.' + areaOf(f) */
export const areaOf = (f) => (f.header === 'strict-transport-security' ? 'https' : AREA_BY_CATEGORY[f.category] || 'scripts');

/** Rule id as a quiet slug under the plain title: "HTTPS Not Enabled" -> "https-not-enabled". */
export const slug = (f) => String(f.title || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

export const isIssue = (f) => kindOf(f) === 'issue';
export const isNote = (f) => kindOf(f) === 'note';
export const isPass = (f) => kindOf(f) === 'pass';
export { kindOf };
