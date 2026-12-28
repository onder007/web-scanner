// src/scan/links.js
// Link extraction for the crawler: every href/src with the tag it came from and its visible text.

import { getAttr, wholeTags } from '../security/htmlScan.js';

const LINK_TAG_RE = /<(a|area|link|script|img|iframe|frame|source|embed)\b[^>]*>/gi;
const LINK_ATTR_RE = /\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i;
const BASE_HREF_RE = /<base\b[^<>]*\shref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i;
const SKIP_LINK_RE = /^(?:#|mailto:|tel:|javascript:|data:|blob:|about:)/i;
const RESOURCE_HINT_RE = /\srel\s*=\s*["']?[^"'>]*\b(?:preconnect|dns-prefetch)\b/i;
const CLOSE_A_RE = /<\/a\s*>/i;
const TAG_ALIAS = { area: 'a', frame: 'iframe', embed: 'source' };
const MAX_TEXT = 120;
const TEXT_WINDOW = 2000; // anchor text is looked for this far after <a>; keeps unclosed tags linear

// Comments and script bodies are not markup; the <script> tag itself stays for its src.
const NOT_MARKUP_RE = /<!--(?:>|->|[\s\S]*?(?:-->|$))|(<script\b[^>]*>)[\s\S]*?(?=<\/script\b|$)/gi;
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

export function decodeEntities(text) {
  return String(text || '').replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (all, name) => {
    if (name[0] === '#') {
      const code = name[1] === 'x' || name[1] === 'X' ? parseInt(name.slice(2), 16) : Number(name.slice(1));
      return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : all;
    }
    return ENTITIES[name.toLowerCase()] ?? all;
  });
}

function attrValue(match) {
  return decodeEntities(match[1] ?? match[2] ?? match[3] ?? '').trim();
}

function cleanText(text) {
  const clean = decodeEntities(text).replace(/\s+/g, ' ').trim();
  return clean.length > MAX_TEXT ? clean.slice(0, MAX_TEXT) : clean;
}

// Visible text of <a>…</a>; falls back to an inner image's alt, then aria-label / title.
function linkText(html, tagEnd, name, tag) {
  if (name === 'a') {
    const after = html.slice(tagEnd, tagEnd + TEXT_WINDOW);
    const close = after.search(CLOSE_A_RE);
    const inner = close >= 0 ? after.slice(0, close) : '';
    const text = cleanText(inner.replace(/<[^>]*>/g, ' '));
    if (text) return text;
    const img = inner.match(/<img\b[^>]*>/i);
    return cleanText((img && getAttr(img[0], 'alt')) || getAttr(tag, 'aria-label') || getAttr(tag, 'title') || '');
  }
  if (name === 'img' || name === 'area') return cleanText(getAttr(tag, 'alt') || getAttr(tag, 'title') || '');
  return cleanText(getAttr(tag, 'title') || '');
}

/**
 * Returns the raw link values with their source tag and text plus the base to resolve them against
 * (<base href> wins over the page URL).
 * @returns {{ links: Array<{ value: string, tag: string, text: string }>, base: string }}
 */
export function extractLinks(html, pageUrl) {
  html = wholeTags(html).replace(NOT_MARKUP_RE, (_, scriptTag) => scriptTag || ' ');
  let base = pageUrl;
  const baseTag = html.match(BASE_HREF_RE);
  if (baseTag) {
    try {
      base = new URL(attrValue(baseTag), pageUrl).href;
    } catch { /* invalid base */ }
  }

  const links = [];
  for (const m of html.matchAll(LINK_TAG_RE)) {
    const [tag, rawName] = m;
    const name = rawName.toLowerCase();
    if (name === 'link' && RESOURCE_HINT_RE.test(tag.slice(0, TEXT_WINDOW))) continue; // connection hints, not links
    const match = tag.match(LINK_ATTR_RE);
    if (!match) continue;
    const value = attrValue(match);
    if (!value || SKIP_LINK_RE.test(value)) continue;
    links.push({ value, tag: TAG_ALIAS[name] || name, text: linkText(html, m.index + tag.length, name, tag) });
  }
  return { links, base };
}

// Local network and loopback addresses (router UI, localhost services, link-local).
// Used so a link on the scanned site cannot make the user's browser send requests to these addresses.
const PRIVATE_V4 = [/^127\./, /^10\./, /^192\.168\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./, /^0\.0\.0\.0$/, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./];

export function isPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (/^[\d.]+$/.test(host)) return PRIVATE_V4.some((re) => re.test(host));
  // new URL() writes [::ffff:127.0.0.1] as ::ffff:7f00:1: turn it back into IPv4
  const mapped = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mapped) {
    const [a, b] = [parseInt(mapped[1], 16), parseInt(mapped[2], 16)];
    return isPrivateHost(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
  }
  if (host.includes(':')) return host === '::1' || host === '::' || /^f[cd]/.test(host) || /^fe[89ab]/.test(host) || /^::ffff:(127|10|192\.168)\./.test(host);
  return false;
}

/** A private address taken from a public site. Scanning your own localhost or LAN stays possible. */
export function isPrivateTarget(url, siteUrl) {
  try {
    return isPrivateHost(new URL(url).hostname) && !isPrivateHost(new URL(siteUrl).hostname);
  } catch {
    return false;
  }
}
