// src/security/postMessageDetector.js
// Scans window.addEventListener('message', ...) usage in the page's JavaScript
// and checks for a missing event.origin check (Cross-Window Message Hijacking).

import { createFinding } from './findingsModel.js';
import { limitText } from './htmlScan.js';

// Window listeners only: window./self./globalThis. or a call with no receiver.
// worker.addEventListener, socket.addEventListener, port.addEventListener do not match.
const LISTENER_REGEX = /(?:^|[^.\w$])(?:(?:window|self|globalThis)\s*\.\s*)?addEventListener\s*\(\s*['"]message['"]\s*,\s*/;
// Is the handler defined inline? With a named function reference the body is not visible, so it is not evaluated.
const INLINE_HANDLER = /^(?:async\s+)?(?:function\b|\(|[\w$]+\s*=>)/;

/**
 * Statically examines the postMessage listeners in script code.
 * @param {string[]} scriptContents - Script texts on the page
 * @param {string} pageUrl - Target URL
 * @returns {Object[]} findings
 */
export function analyzePostMessageSecurity(scriptContents, pageUrl) {
  if (!scriptContents || scriptContents.length === 0) return [];

  // The same listener appears in both the inline script and the page HTML: deduplicate by snippet
  const unsafe = new Set();
  for (const raw of scriptContents) {
    const code = limitText(raw);
    if (!code) continue;

    const re = new RegExp(LISTENER_REGEX.source, 'g');
    let match;
    while ((match = re.exec(code)) !== null) {
      const start = match.index + match[0].indexOf('addEventListener');
      const handler = code.substring(re.lastIndex, re.lastIndex + 1000);
      if (!INLINE_HANDLER.test(handler)) continue;
      if (/\.origin\b/.test(handler)) continue; // event.origin, e.origin, msg.origin...
      // Drop the text after the script in the HTML copy so it yields the same key as the inline version
      unsafe.add(code.substring(start, start + 150).split('</script')[0].replace(/\s+/g, ' ').trim());
    }
  }

  if (unsafe.size === 0) return [];
  const samples = [...unsafe].slice(0, 3);
  return [createFinding({
    category: 'xss-risk',
    title: 'Unsafe PostMessage Listener (Missing Origin Verification)',
    severity: 'medium',
    confidence: 'low', // static match: the origin check is searched in a 1000 character body
    url: pageUrl,
    evidence: `${unsafe.size} "message" event listener(s) do not appear to check event.origin:\n${samples.map(s => `  ${s}...`).join('\n')}`,
    recommendation: 'Always verify `event.origin` in postMessage handlers before processing data or invoking DOM sinks. Example: `if (event.origin !== "https://trusted.com") return;`'
  })];
}
