// src/scan/sitemap.js
// Sitemap discovery: robots.txt "Sitemap:" lines + /sitemap.xml, sitemap index files followed.
// Compressed .xml.gz files are skipped (no decompression in the worker without a dependency).

import { decodeEntities, isPrivateTarget } from './links.js';
import { readText } from './readText.js';

const MAX_SITEMAP_FILES = 50;
const MAX_SITEMAP_BYTES = 50 * 1024 * 1024; // sitemaps.org limit for one uncompressed file
const LOC_RE = /<loc>(?:\s*<!\[CDATA\[([^\]]*)\]\]>\s*|([^<]*))<\/loc>/gi;
const ROBOTS_SITEMAP_RE = /^\s*sitemap\s*:\s*(\S+)/gim;

function locs(xml) {
  const out = [];
  for (const m of xml.matchAll(LOC_RE)) {
    const value = decodeEntities((m[1] ?? m[2] ?? '').trim());
    if (value) out.push(value);
  }
  return out;
}

async function fetchText(url, timeout, signal) {
  try {
    const res = await fetch(url, {
      credentials: 'omit',
      cache: 'no-store',
      signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]),
    });
    if (!res.ok || Number(res.headers.get('content-length')) > MAX_SITEMAP_BYTES) {
      res.body?.cancel().catch(() => {});
      return null;
    }
    const { text, over } = await readText(res, MAX_SITEMAP_BYTES);
    return over ? null : text;
  } catch {
    return null;
  }
}

/**
 * @param {string} siteUrl - start URL; a URL ending in .xml is read as the sitemap itself
 * @param {{ timeout: number, signal: AbortSignal, limit: number, log: Function }} opts
 * @returns {Promise<{ urls: Array<{ url: string, sitemap: string }>, sitemaps: string[] }>}
 */
export async function discoverSitemapUrls(siteUrl, { timeout, signal, limit, log }) {
  const origin = new URL(siteUrl).origin;
  const queue = [];
  if (/\.xml$/i.test(new URL(siteUrl).pathname)) queue.push(siteUrl);

  const robots = await fetchText(`${origin}/robots.txt`, timeout, signal);
  if (robots) for (const m of robots.matchAll(ROBOTS_SITEMAP_RE)) queue.push(m[1]);
  queue.push(`${origin}/sitemap.xml`);

  const seen = new Set();
  const pages = new Set();
  const urls = [];
  const sitemaps = [];
  while (queue.length && seen.size < MAX_SITEMAP_FILES && urls.length < limit && !signal.aborted) {
    let file;
    try {
      file = new URL(queue.shift(), origin).href;
    } catch {
      continue;
    }
    if (seen.has(file)) continue;
    seen.add(file);
    if (isPrivateTarget(file, siteUrl)) {
      log(`Sitemap skipped (private network address): ${file}`, 'warning');
      continue;
    }
    if (/\.gz$/i.test(new URL(file).pathname)) {
      log(`Sitemap skipped (compressed .xml.gz is not supported): ${file}`, 'warning');
      continue;
    }
    const xml = await fetchText(file, timeout, signal);
    if (!xml) continue;
    if (xml.charCodeAt(0) === 0x1f && xml.charCodeAt(1) === 0xfffd) {
      log(`Sitemap skipped (gzip content): ${file}`, 'warning');
      continue;
    }
    if (/<sitemapindex[\s>]/i.test(xml)) {
      const children = locs(xml);
      log(`Sitemap index ${file}: ${children.length} sitemaps`, 'info');
      queue.push(...children);
      continue;
    }
    if (!/<urlset[\s>]/i.test(xml)) continue;
    sitemaps.push(file);
    let added = 0;
    for (const loc of locs(xml)) {
      if (urls.length >= limit) break;
      if (pages.has(loc)) continue;
      pages.add(loc);
      urls.push({ url: loc, sitemap: file });
      added++;
    }
    log(`Sitemap ${file}: ${added} URLs`, 'info');
  }
  if (queue.length && seen.size >= MAX_SITEMAP_FILES) log(`Sitemap file limit reached (${MAX_SITEMAP_FILES}).`, 'warning');
  return { urls, sitemaps };
}
