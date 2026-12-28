// Scan settings sheet: native popover id="settings" (right sheet, bottom sheet < 480px).
// Opened by any button with popovertarget="settings" (Links gear, menu). Data: useApp().scanOptions/setScanOptions,
// links.start(url, options) for "Save and rescan" / "Start scan".
// Edits a draft; nothing is stored until Save / Start.
import { useState } from 'react';
import { Popover, IconButton, Button, Icon, FieldMessage, hidePopover } from './ui';
import { useApp, checkTarget, extUrl, openTab } from '../state';
import { useT } from '../utils/i18n.js';
import '../styles/screens/home.css';

const BAD_SHOWN = 20; // Only the first 20 bad lines are listed; the count covers all of them
// number fields: [key, min, max]
const RANGES = { maxUrls: [0, Number.MAX_SAFE_INTEGER], delay: [0, 60000], maxConcurrency: [1, 10] };

/** Lines of a pasted list: unique URLs to check and the lines that aren't URLs. */
export function parseList(text) {
  const urls = [];
  const bad = [];
  String(text || '').split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    const r = checkTarget(line);
    if (r.url) { if (!urls.includes(r.url)) urls.push(r.url); } else bad.push({ n: i + 1, text: line });
  });
  return { urls, bad };
}

const intIn = (v, [min, max]) => /^\d+$/.test(String(v).trim()) && +v >= min && +v <= max;
const originOf = (url) => { try { return new URL(url).origin; } catch { return ''; } };

export default function SettingsSheet() {
  const t = useT();
  const { scanOptions, setScanOptions, links, security, tab, go } = useApp();
  const [d, setD] = useState(scanOptions);
  const [touched, setTouched] = useState(false);

  // the site a rescan / sitemap default is about: last link scan, else the open tab, else the last security scan
  const site = [links.meta?.url, tab.url, security.meta?.url].find((u) => u && checkTarget(u).url) || '';
  const defaultSitemap = originOf(site) ? `${originOf(site)}/sitemap.xml` : '';

  const onToggle = (open) => {
    if (!open) return;
    setD({ ...scanOptions, sitemapUrl: scanOptions.sitemapUrl || defaultSitemap, list: (scanOptions.urls || []).join('\n') });
    setTouched(false);
  };
  const set = (patch) => setD((x) => ({ ...x, ...patch }));

  const { source } = d;
  const list = source === 'list' ? parseList(d.list) : { urls: [], bad: [] };
  const bad = Object.fromEntries(Object.entries(RANGES)
    .filter(([k, r]) => !intIn(d[k], r)).map(([k, r]) => [k, r]));
  const listEmpty = source === 'list' && list.urls.length === 0;
  const sitemapErr = source === 'sitemap' && links.error === 'err.sitemap_not_found';

  const patchOf = () => ({
    source,
    sitemapUrl: d.sitemapUrl?.trim() || '',
    urls: source === 'list' ? list.urls : scanOptions.urls,
    maxUrls: +d.maxUrls,
    delay: +d.delay,
    maxConcurrency: +d.maxConcurrency,
    external: !!d.external,
  });
  const valid = () => { setTouched(true); return !Object.keys(bad).length && !listEmpty; };

  const save = () => {
    if (!valid()) return;
    setScanOptions(patchOf());
    hidePopover('settings');
  };
  // links.start asks Chrome for access first: called directly in the click
  const saveAndScan = () => {
    if (!valid()) return;
    const patch = patchOf();
    setScanOptions(patch);
    const target = source === 'list' ? patch.urls[0] : source === 'sitemap' ? patch.sitemapUrl || site : site;
    links.start(target, { ...scanOptions, ...patch });
    hidePopover('settings');
    go('links');
  };

  const num = (k, label, help) => (
    <div className="sf">
      <div className="sline">
        <label className="flabel" htmlFor={`set-${k}`}>{label}</label>
        <input
          type="number" id={`set-${k}`} value={d[k]} min={RANGES[k][0]} max={RANGES[k][1]} step={k === 'delay' ? 50 : 1}
          aria-invalid={touched && bad[k] ? true : undefined} aria-describedby={touched && bad[k] ? `set-${k}-msg` : undefined}
          onChange={(e) => set({ [k]: e.target.value })}
        />
      </div>
      {touched && bad[k]
        ? <FieldMessage kind="err" id={`set-${k}-msg`}>{t('set.range', { min: t.num(bad[k][0]), max: t.num(bad[k][1]) })}</FieldMessage>
        : <p className="help">{help}</p>}
    </div>
  );

  const srcBtn = (k, label) => <button type="button" aria-pressed={source === k} onClick={() => set({ source: k })}>{label}</button>;

  return (
    <Popover id="settings" role="dialog" labelledBy="set-h" onToggle={onToggle}>
      <div className="sh">
        <h2 id="set-h">{t('menu.scanSettings')}</h2>
        <IconButton icon="x" label={t('common.close')} onClick={() => hidePopover('settings')} />
      </div>
      <div className="sb">
        <div className="sf">
          <span className="flabel" id="set-src">{t('set.what')}</span>
          <div className="segc" role="group" aria-labelledby="set-src">
            {srcBtn('crawl', t('set.crawl'))}{srcBtn('sitemap', t('set.sitemap'))}{srcBtn('list', t('set.list'))}
          </div>
          {source === 'crawl' && <p className="help">{t('set.crawlHelp')}</p>}
          {source === 'sitemap' && (
            <>
              <input
                type="text" value={d.sitemapUrl} spellCheck={false} aria-label={t('set.sitemapAria')} placeholder="https://www.example.com/sitemap.xml"
                aria-invalid={sitemapErr || undefined} onChange={(e) => { set({ sitemapUrl: e.target.value }); if (links.error) links.clearError(); }}
              />
              {sitemapErr ? <FieldMessage kind="err">{t('err.sitemap_not_found')}</FieldMessage> : <p className="help">{t('set.sitemapHelp')}</p>}
            </>
          )}
          {source === 'list' && (
            <>
              <textarea
                wrap="off" spellCheck={false} value={d.list} aria-label={t('set.list')} placeholder={t('set.listPlaceholder')}
                aria-invalid={touched && listEmpty ? true : undefined} onChange={(e) => set({ list: e.target.value })}
              />
              {touched && listEmpty && <FieldMessage kind="err">{t('set.listEmpty')}</FieldMessage>}
              {list.bad.length > 0 && (
                <>
                  <FieldMessage kind="warn2">
                    {t('set.listSkip', { n: list.bad.length === 1 ? 1 : t.num(list.bad.length) })}{' '}
                    {t('set.listWill', { n: list.urls.length === 1 ? 1 : t.num(list.urls.length) })}
                  </FieldMessage>
                  <ul className="badl">
                    {list.bad.slice(0, BAD_SHOWN).map((b) => (
                      <li key={b.n}><span className="t3">{t('set.line')} {t.num(b.n)}</span><code>{b.text}</code></li>
                    ))}
                  </ul>
                </>
              )}
              {!list.bad.length && !(touched && listEmpty) && <p className="help">{t('set.listHelp')}</p>}
            </>
          )}
        </div>
        {num('maxUrls', t('set.max'), t('set.maxHelp'))}
        <div className="sf">
          <div className="sline">
            <label className="flabel" htmlFor="set-ext">{t('set.external')}</label>
            <input type="checkbox" className="sw" id="set-ext" checked={!!d.external} onChange={(e) => set({ external: e.target.checked })} />
          </div>
          <p className="help">{t('set.externalHelp')}</p>
        </div>
        {num('delay', t('set.delay'), t('set.delayHelp'))}
        {num('maxConcurrency', t('set.conc'), t('set.concHelp'))}
      </div>
      <div className="sfoot">
        <Button variant="ghost" className="optlink" onClick={() => { hidePopover('settings'); openTab(extUrl('options.html')); }}>
          {t('set.more')} <Icon name="out" />
        </Button>
        {source === 'crawl' ? (
          <>
            <Button className="save" onClick={save}>{t('set.save')}</Button>
            <Button variant="primary" onClick={saveAndScan}>{t('set.saveRescan')}</Button>
          </>
        ) : (
          <Button variant="primary" onClick={saveAndScan}>{t('set.start')}</Button>
        )}
      </div>
    </Popover>
  );
}
