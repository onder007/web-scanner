// src/security/sourceMapDetector.js
// Checks with a GET request whether the `<file>.js.map` source map next to the
// first party JavaScript files loaded on the page is publicly accessible.
// Only responses whose body really is source map JSON are reported.

import { createFinding } from './findingsModel.js';

/**
 * Checks the .map files of script URLs.
 * @param {string[]} scriptSrcs - <script src="..."> URLs loaded on the page
 * @param {string} pageUrl - Target URL
 * @returns {Promise<Object[]>}
 */
export async function detectExposedSourceMaps(scriptSrcs, pageUrl) {
  const findings = [];
  if (!scriptSrcs || scriptSrcs.length === 0) return findings;

  let pageOrigin = '';
  try { pageOrigin = new URL(pageUrl).origin; } catch { return findings; }

  // Check map files of same origin (first party) scripts only (third parties excluded)
  const candidateScripts = scriptSrcs
    .filter(src => {
      try {
        const u = new URL(src);
        return u.origin === pageOrigin && u.pathname.endsWith('.js');
      } catch {
        return false;
      }
    })
    .slice(0, 5); // check at most the first 5 main bundles to avoid excessive requests

  for (const src of candidateScripts) {
    // Drop query and hash: `app.js?ver=1` → `app.js.map` (otherwise the JS file itself is returned)
    const u = new URL(src);
    u.search = '';
    u.hash = '';
    u.pathname += '.map';
    const mapUrl = u.href;
    try {
      const response = await fetch(mapUrl, {
        method: 'GET',
        credentials: 'omit',
        signal: AbortSignal.timeout(3500),
      });
      if (!response.ok || !response.body) continue;

      // Read only the first chunk. Do not download large map files
      const reader = response.body.getReader();
      const { value } = await reader.read();
      reader.cancel().catch(() => {});
      const head = new TextDecoder().decode(value || new Uint8Array()).slice(0, 65536);

      if (isSourceMapJson(head)) {
        findings.push(createFinding({
          category: 'sensitive-resource',
          title: 'Exposed JavaScript Source Map (.map) Detected',
          severity: 'medium',
          confidence: 'high',
          url: mapUrl,
          evidence: `A source map is publicly accessible at "${mapUrl}". Anyone can use it to rebuild the original, unminified source code, including comments and internal paths.`,
          recommendation: 'Do not deploy .map files to production, or block public access to them. Vite: build.sourcemap = false. Next.js: productionBrowserSourceMaps = false. Or deny *.map at the web server or CDN.'
        }));
        break; // one hit is enough, stop further requests
      }
    } catch {
      // Silently skip on network error or timeout
    }
  }

  return findings;
}

// Source map v3: `{"version":3, ..., "sources"|"mappings": ...}` (optional `)]}'` prefix)
function isSourceMapJson(text) {
  const t = text.replace(/^\)\]\}'[^\n]*\n/, '').trimStart();
  return t.startsWith('{') && /"version"\s*:\s*3\b/.test(t) && (t.includes('"mappings"') || t.includes('"sources"'));
}
