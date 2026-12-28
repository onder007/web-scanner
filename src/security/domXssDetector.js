import { createFinding } from './findingsModel.js';

// No /g flag: .test() keeps no lastIndex state, every script is scanned from the start.
// Only assignment counts (not an `==` comparison). Names like geolocation do not match.
const DANGEROUS_SINKS = [
  { name: 'innerHTML', regex: /\.(?:inner|outer)HTML\s*\+?=(?!=)/ },
  { name: 'document.write()', regex: /\bdocument\.write(?:ln)?\s*\(/ },
  { name: 'eval()', regex: /(?:^|[^.\w$])eval\s*\(/ },
  { name: 'setTimeout/setInterval with string', regex: /\b(?:setTimeout|setInterval)\s*\(\s*['"`]/ },
  { name: 'location.href assignment', regex: /\blocation(?:\.href)?\s*=(?!=)/ }
];

const SOURCES = [
  'location.search',
  'location.hash',
  'document.referrer',
  'window.name'
];

/**
 * Statically looks for both a user controlled source and a dangerous sink in the same block of the
 * page's inline scripts. There is no flow analysis, so the result is at the "needs manual review"
 * level. Sink use alone is reported by passiveInputDetector.
 * @param {string[]} inlineScripts - Contents of the <script> blocks on the page
 * @param {string} url - Scanned URL
 * @returns {Array}
 */
export function detectDomXssSinks(inlineScripts, url) {
  const findings = [];
  if (!inlineScripts || inlineScripts.length === 0) return findings;

  inlineScripts.forEach((rawCode, index) => {
    if (!rawCode || typeof rawCode !== 'string') return;
    const scriptCode = rawCode.slice(0, 200000);

    const foundSinks = DANGEROUS_SINKS.filter(sink => sink.regex.test(scriptCode));
    if (foundSinks.length === 0) return;
    const foundSources = SOURCES.filter(source => scriptCode.includes(source));
    if (foundSources.length === 0) return;

    findings.push(createFinding({
      category: 'xss-risk',
      title: 'Potential DOM XSS Vulnerability',
      severity: 'medium',
      confidence: 'low', // static match, data flow not verified
      url: url,
      evidence: `Inline script #${index + 1} reads ${foundSources.join(', ')} and also uses ${foundSinks.map(s => s.name).join(', ')}. If that input reaches the sink without encoding, DOM-based XSS is possible.`,
      recommendation: 'Review how the input flows into the sink. Use textContent instead of innerHTML, validate URLs before assigning them to location, and sanitize HTML with a library such as DOMPurify.'
    }));
  });

  return findings;
}
