// src/security/htmlScan.js
// Linear time tag and attribute reading helpers for untrusted HTML.
// Page content may be attacker controlled: instead of backtracking regexes,
// a single pass scan is done and input size is capped (ReDoS protection).

export const MAX_SCAN_CHARS = 1000000;

/**
 * Drops what follows the last ">". No complete tag can be there, but without the cut every unclosed "<a"
 * makes /<a\b[^>]*>/ search to the end of the page: 160 KB of "<script " took five seconds.
 */
export const wholeTags = (html) => html.slice(0, html.lastIndexOf('>') + 1);

/** Cuts the text to scan at the upper limit. */
export function limitText(text) {
  if (!text || typeof text !== 'string') return '';
  return text.length > MAX_SCAN_CHARS ? text.slice(0, MAX_SCAN_CHARS) : text;
}

/**
 * Returns the opening tags with the given names: [{ name, raw }].
 * `raw` is the tag text from `<` to the first `>`.
 * @param {string} html
 * @param {string[]} names - lowercase tag names
 */
export function findTags(html, names) {
  const tags = [];
  const text = limitText(html);
  if (!text) return tags;
  const re = new RegExp(`<(${names.join('|')})(?=[\\s/>])`, 'gi');
  let m;
  while ((m = re.exec(text)) !== null) {
    const end = text.indexOf('>', re.lastIndex);
    if (end < 0) break; // unclosed tag: no complete tag after it
    tags.push({ name: m[1].toLowerCase(), raw: text.slice(m.index, end + 1) });
    re.lastIndex = end + 1;
  }
  return tags;
}

/**
 * Reads an attribute value from raw tag text (null if missing).
 * Only the exact attribute name matches: `src` does not match `data-src`.
 */
export function getAttr(raw, name) {
  const m = raw.match(new RegExp(`[\\s"'/]${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i'));
  return m ? (m[1] ?? m[2] ?? m[3]) : null;
}
