// Links: empty state, live scan, report (view 'links'). Data: useApp().links, useApp().scanOptions.
// Broken first, then redirects; OK rows folded under the Issues filter.
// Wide (>= 760px): verdict, source line and filters on top, the table in one full-width scroll pane.
import { Fragment, useEffect, useMemo, useState } from 'react';
import { useApp, isBroken, isRedirect, relPath, hostOf, checkTarget } from '../state';
import {
  Verdict, CountBox, SevBar, Segs, Seg, Chips, Button, CopyButton, Icon, Dot, Progress, FieldMessage,
} from '../components/ui';
import ExportMenu from '../components/ExportMenu.jsx';
import { useT } from '../utils/i18n.js';
import { openAndOutline } from './links/openPage.js';
import { prefillOf, useHostAccess } from './HomeScreen.jsx';
import '../styles/screens/links.css';

const ROWS_STEP = 300; // rows drawn at once; a long "All" list grows by this much per click
const SRC_STEP = 50; // source pages listed at once in an open row

// one class per row, so counts, filters and colors always agree
const classOf = (r) => (isBroken(r) ? 'broken' : isRedirect(r) ? 'redirect' : 'ok');
const COLOR = { broken: '--sev-critical', redirect: '--sev-low', ok: '--success' };
const ORDER = { broken: 0, redirect: 1, ok: 2 };
const FILTERS = {
  issues: (r) => classOf(r) !== 'ok',
  broken: (r) => classOf(r) === 'broken',
  redirects: (r) => classOf(r) === 'redirect',
  external: (r) => r.kind === 'external',
  all: () => true,
};
const chainColor = (s) => (!s || s >= 400 ? '--sev-critical' : s >= 300 ? '--sev-low' : '--success');

function pageName(s, host, t) {
  if (s.tag === 'sitemap') return t('links.sitemap');
  const p = relPath(s.page, host);
  return p === '/' ? t('links.homePage') : p;
}

function srcLabel(s, t) {
  if (s.tag === 'a') return s.text ? t('links.textLink', { text: s.text }) : t('links.textNone');
  const key = { img: 'links.tagImg', script: 'links.tagScript', link: 'links.tagLink', iframe: 'links.tagIframe', source: 'links.tagSource', sitemap: 'links.tagSitemap' }[s.tag];
  return key ? t(key) : `<${s.tag}>`;
}

// "/blog/<wbr>gear-guide": a wrapped path breaks between segments; external links keep their host, dimmed
function LinkPath({ url, host }) {
  const h = hostOf(url);
  const p = relPath(url, host);
  const ext = h && h !== host;
  const rest = ext ? p.slice(h.length) : p;
  const parts = rest.split('/');
  return (
    <>
      {ext && <span className="ext">{h}</span>}
      {parts.map((seg, i) => (
        <Fragment key={i}>{seg}{i < parts.length - 1 && <>/<wbr /></>}</Fragment>
      ))}
    </>
  );
}

function LinkRow({ r, host, open, onToggle, live }) {
  const t = useT();
  const [srcMax, setSrcMax] = useState(SRC_STEP);
  const k = classOf(r);
  const col = COLOR[k];
  const srcs = r.sources || [];
  const names = srcs.map((s) => pageName(s, host, t));
  const fo = srcs.length ? t('links.foundOn', { n: srcs.length, names: names.slice(0, 5).join(', ') }) : t('links.startUrl');
  const first = srcs[0];
  const text = first && (first.text ? `“${first.text}”` : first.tag === 'img' ? t('links.image') : '');
  const redirect = isRedirect(r);
  const last = r.redirectDestination || r.chain?.[r.chain.length - 1]?.url || '';
  const sub = redirect
    ? `→ ${r.finalStatus || t('links.err')} ${relPath(last, host)}`
    : k === 'broken' ? (r.statusCode === 0 ? r.error || r.statusText : text) : '';
  return (
    <>
      {/* live rows (scan still running) are not opened: their sources keep growing */}
      <Row live={live} open={open} onToggle={onToggle}>
        <span className="st" style={{ '--c': `var(${col})` }}><Dot c={col} />{r.statusCode || t('links.err')}</span>
        <span className="lpath">
          <span className="p"><LinkPath url={r.url} host={host} /></span>
          {sub && <span className="s">{sub}</span>}
          {!open && <span className="s fo">{fo}</span>}
        </span>
        <span className="lfound">
          {srcs.length ? <>{names[0]}{srcs.length > 1 && <> <span className="t3">+{srcs.length - 1}</span></>}</> : <span className="t3">—</span>}
        </span>
        <span className="ltime">{r.responseTime != null ? t('links.ms', { n: t.num(r.responseTime) }) : '—'}</span>
        {!live && <Icon name="lchev" />}
      </Row>
      {open && (
        <div className="lx">
          {redirect && (
            <>
              <h4>{t('links.redirectChain')}</h4>
              <ol className="chain">
                {r.chain.map((c, i) => (
                  <li key={i} style={{ '--c': `var(${chainColor(c.status)})` }}><b>{c.status || t('links.err')}</b><span>{c.url}</span></li>
                ))}
              </ol>
            </>
          )}
          {srcs.length > 0 && <h4>{t('links.foundOnTitle', { n: srcs.length })}</h4>}
          {srcs.slice(0, srcMax).map((s, i) => (
            <div className="src" key={i}>
              <span className="nm">
                <b>{names[i]}</b>
                <span className="u">{s.page}</span>
                <span>{srcLabel(s, t)}</span>
              </span>
              <span className="toolbar">
                <Button icon="out" title={t('links.openPageTitle')} onClick={() => openAndOutline(s.page, r.url)}>{t('links.openPage')}</Button>
                <CopyButton text={s.page} label={t('links.copyPage')} />
              </span>
            </div>
          ))}
          {srcs.length > srcMax && (
            <button type="button" className="more" onClick={() => setSrcMax((m) => m + SRC_STEP * 4)}>
              <Icon name="chev" />{t('links.morePages', { n: srcs.length - srcMax })}
            </button>
          )}
          {k !== 'ok' && <p>{k === 'broken' ? t('links.adviceBroken') : t('links.adviceRedirect')}</p>}
        </div>
      )}
    </>
  );
}

const Row = ({ live, open, onToggle, children }) => (live
  ? <div className="lrow">{children}</div>
  : <button type="button" className="lrow" aria-expanded={open} onClick={onToggle}>{children}</button>);

const TableHead = ({ t }) => (
  <div className="lt-head">
    <span>{t('links.hStatus')}</span><span>{t('links.hLink')}</span><span className="lfound">{t('links.hFound')}</span><span className="r">{t('links.hTime')}</span>
  </div>
);

// Numbers inside sentences: plural forms need the number (n === 1), big ones get separators.
const nn = (t, x) => (x >= 1000 ? t.num(x) : x);

function useCounts(rows) {
  return useMemo(() => {
    let broken = 0, redirects = 0, external = 0;
    const pages = new Map(); // source page -> broken links on it
    const all = new Set(); // every page links were found on
    for (const r of rows) {
      const k = classOf(r);
      if (r.kind === 'external') external++;
      for (const s of r.sources || []) if (s.tag !== 'sitemap') all.add(s.page);
      if (k === 'redirect') redirects++;
      if (k !== 'broken') continue;
      broken++;
      for (const p of new Set((r.sources || []).filter((s) => s.tag !== 'sitemap').map((s) => s.page))) pages.set(p, (pages.get(p) || 0) + 1);
    }
    let top = null;
    for (const [page, n] of pages) if (!top || n > top.n) top = { page, n };
    // worst first; inside a class the link found on most pages first, then scan order
    const sorted = rows.map((r, i) => [r, i])
      .sort((a, b) => ORDER[classOf(a[0])] - ORDER[classOf(b[0])] || (b[0].sources?.length || 0) - (a[0].sources?.length || 0) || a[1] - b[1])
      .map((x) => x[0]);
    return { total: rows.length, broken, redirects, external, ok: rows.length - broken - redirects, pages: pages.size, top, crawled: all.size, sorted };
  }, [rows]);
}

function whyText(t, c, host, stopped) {
  // a stopped scan only knows the URLs it reached: say so, no claims about the rest
  if (stopped) {
    const head = t('links.stoppedAfter', { n: nn(t, c.total) });
    return c.broken ? `${head} ${whyText(t, c, host)}` : `${head} ${t('links.noneSoFar')}`;
  }
  if (!c.broken) return c.redirects ? t('links.whyRedirects', { n: nn(t, c.redirects) }) : t('links.whyClean', { n: nn(t, c.total) });
  const n = nn(t, c.broken);
  if (!c.top) return t('links.whyNoPage', { n });
  const home = relPath(c.top.page, host) === '/';
  const name = relPath(c.top.page, host);
  if (c.pages === 1) return home ? t('links.whyOneHome', { n }) : t('links.whyOnePage', { n, page: name });
  const start = c.top.n > 1 ? ' ' + (home ? t('links.startHome', { n: c.top.n }) : t('links.startPage', { page: name, n: c.top.n })) : '';
  return t('links.whyPages', { n, pages: nn(t, c.pages) }) + start;
}

// Scan again / Find broken links, with the source chosen in Scan settings.
function useStart() {
  const { links, scanOptions } = useApp();
  return (url) => {
    const target = scanOptions.source === 'list' && scanOptions.urls?.length ? scanOptions.urls[0] : url;
    return links.start(target, scanOptions);
  };
}

const GearButton = ({ t, size }) => (
  <Button square size={size} icon="gear" popovertarget="settings" aria-label={t('links.settings')} title={t('links.settings')} />
);

export default function LinksScreen() {
  const { links } = useApp();
  const running = links.status === 'running' || links.status === 'paused';
  if (!links.results.length && !running) return <LinksEmpty />;
  return <LinksReport running={running} />;
}

function LinksEmpty() {
  const t = useT();
  const { links, tab, go } = useApp();
  const start = useStart();
  const granted = useHostAccess();
  // the open tab's site (as on Security), else the last link scan's address
  const prefill = prefillOf(tab.url) || links.meta?.url || '';
  const [url, setUrl] = useState(prefill);
  const [asking, setAsking] = useState(false);
  // the tab address arrives after the first render (and follows the tab in the side panel)
  const [edited, setEdited] = useState(false);
  useEffect(() => { if (!edited) setUrl(prefill); }, [prefill, edited]);
  const err = links.error;
  const host = checkTarget(url).host || hostOf(url) || url;
  const fromTab = !!tab.url && url === prefillOf(tab.url);
  const onSubmit = (e) => {
    e.preventDefault();
    // start() asks Chrome for access inside this event; the note says so while Chrome's prompt is open
    setAsking(granted === false);
    start(url).finally(() => setAsking(false));
  };
  const msg = err
    ? <FieldMessage kind="err" id="lu-msg">{t(err, { host })}</FieldMessage>
    : asking && checkTarget(url).host ? <FieldMessage kind="info" id="lu-msg">{t('perm.ask', { host })}</FieldMessage> : null;
  return (
    <section className="home lnk-empty">
      <h1>{t('links.emptyTitle')}</h1>
      <p className="lead">{t('links.emptyLead')}</p>
      <p className="expect">{t('links.expect')}</p>
      <form className="field" onSubmit={onSubmit} noValidate>
        <label htmlFor="lu">{t('links.fieldLabel')}{fromTab && ` · ${t('home.openTab')}`}</label>
        <div className="frow">
          <input
            id="lu" value={url} spellCheck={false} autoComplete="off" placeholder="www.example.com"
            aria-invalid={err ? true : undefined} aria-describedby={msg ? 'lu-msg' : undefined}
            onChange={(e) => { setEdited(true); setUrl(e.target.value); if (err) links.clearError(); }}
          />
          <Button type="submit" variant="primary" size="lg">{t('common.findBrokenLinks')}</Button>
          <GearButton t={t} size="lg" />
          {msg}
        </div>
        <p className="hint"><Icon name="info" /><span>{t('links.hint')}{!asking && granted !== true && ` ${t('home.hintPerm')}`}</span></p>
      </form>
      <div className="alt">
        <span>{t('links.altSecurity')}</span>
        <Button onClick={() => go('home')}>{t('common.scanThisSite')}</Button>
      </div>
    </section>
  );
}

function LinksReport({ running }) {
  const t = useT();
  const { links, wide, go, tab } = useApp();
  const start = useStart();
  const [filter, setFilter] = useState('issues');
  const [q, setQ] = useState('');
  const [opened, setOpened] = useState(null); // Set of open urls; null = the first row is open
  const [showOk, setShowOk] = useState(false);
  const [rowsMax, setRowsMax] = useState(ROWS_STEP);
  const rows = links.results;
  const c = useCounts(rows);
  const host = links.meta?.host || hostOf(rows[0]?.url || '') || tab.host;
  const date = links.meta?.finishedAt || links.meta?.startedAt;

  const needle = q.trim().toLowerCase();
  const match = (r) => !needle || r.url.toLowerCase().includes(needle)
    || (r.sources || []).some((s) => s.page.toLowerCase().includes(needle) || (s.text || '').toLowerCase().includes(needle));
  const shown = c.sorted.filter((r) => FILTERS[filter](r) && match(r));
  const okRows = filter === 'issues' ? c.sorted.filter((r) => classOf(r) === 'ok' && match(r)) : [];
  const list = showOk ? shown.concat(okRows) : shown;
  const defaultOpen = !running && shown[0]?.url;
  const isOpen = (r) => (opened ? opened.has(r.url) : r.url === defaultOpen);
  const toggle = (r) => setOpened((o) => {
    const next = new Set(o || (defaultOpen ? [defaultOpen] : []));
    if (next.has(r.url)) next.delete(r.url); else next.add(r.url);
    return next;
  });
  const linkRows = (arr, offset = 0) => arr.slice(0, Math.max(0, rowsMax - offset)).map((r) => (
    <LinkRow key={r.url} r={r} host={host} open={isOpen(r)} onToggle={() => toggle(r)} />
  ));
  const moreRows = (n) => n > rowsMax && (
    <button type="button" className="more" onClick={() => setRowsMax((m) => m + ROWS_STEP)}>
      <Icon name="chev" />{t('links.moreRows', { n: t.num(Math.min(ROWS_STEP, n - rowsMax)) })}
    </button>
  );
  const okFold = filter === 'issues' && !showOk && okRows.length > 0 && (
    <button type="button" className="more" onClick={() => setShowOk(true)}>
      <Icon name="chev" />{t('links.okShow', { n: nn(t, okRows.length) })}
    </button>
  );
  const panes = (top, body) => (wide ? <>{top}<div className="panes full"><div className="pane"><div className="ltable">{body}</div></div></div></> : <>{top}{body}</>);
  const err = links.error && <FieldMessage kind="err">{t(links.error, { host })}</FieldMessage>;

  // ── live scan ──
  if (running) {
    const { scannedUrls = 0, totalUrls = 0 } = links.stats;
    const broken = c.sorted.filter((r) => classOf(r) === 'broken');
    const latest = rows[rows.length - 1];
    const v = (
      <Verdict
        box={<CountBox n={t.num(c.broken)} label={t('links.broken')} aria={t('links.brokenSoFar', { n: nn(t, c.broken) })} />}
        host={host}
        when={links.status === 'paused' ? t('status.paused') : t('links.checking')}
        why={<Progress value={scannedUrls} max={Math.max(totalUrls, scannedUrls, 1)} label={t('links.scanLabel')} />}
        bar={(
          <div className="sev">
            <Segs>
              <Seg><b className="t1">{t.num(scannedUrls)} / {t.num(totalUrls)}</b>&nbsp;{t('links.checkedWord')}</Seg>
              <Seg dot={c.broken ? '--sev-critical' : undefined} dim={!c.broken}>{t('links.nBroken', { n: t.num(c.broken) })}</Seg>
            </Segs>
          </div>
        )}
        actions={<Button icon="stop" onClick={links.stop}>{t('common.stop')}</Button>}
      />
    );
    return panes(<>{v}{err}</>, (
      <>
        <h2 className="gh">
          <span className="nb">{t('links.foundSoFar')} <span className="c num">{t.num(c.broken)}</span></span>
          <span className="sub hide-sm">{t('links.liveSub')}</span>
        </h2>
        {broken.length > 0 && <TableHead t={t} />}
        {broken.slice(0, rowsMax).map((r) => <LinkRow key={r.url} r={r} host={host} live />)}
        {moreRows(broken.length)}
        {latest && (
          <p className="live t3"><span className="pulse" aria-hidden="true" />{t('links.liveNow')} <span className="mono lnk-now">{relPath(latest.url, host)}</span></p>
        )}
      </>
    ));
  }

  // ── report ──
  const stopped = links.status === 'stopped';
  const clean = !c.broken && !c.redirects;
  const when = [date && t.when(date), links.status === 'stopped' && t('status.stopped')]
    .filter(Boolean).join(' · ');
  const sevBar = clean
    ? (
      <SevBar parts={[[c.total, '--success']]}>
        <Segs>
          <Seg>{t('links.nChecked', { n: t.num(c.total) })}</Seg>
          <Seg dim>{t('links.nBroken', { n: 0 })}</Seg>
          <Seg dim>{t('links.nRedirects', { n: 0 })}</Seg>
          <Seg>{t('links.nOk', { n: t.num(c.ok) })}</Seg>
        </Segs>
      </SevBar>
    ) : (
      <SevBar parts={[[c.broken, '--sev-critical'], [c.redirects, '--sev-low'], [c.ok, '--border-control']]}>
        <Segs>
          <Seg>{t('links.nChecked', { n: t.num(c.total) })}</Seg>
          <Seg dim={!c.broken}>{t('links.nBroken', { n: t.num(c.broken) })}</Seg>
          <Seg dim={!c.redirects}>{t('links.nRedirects', { n: nn(t, c.redirects) })}</Seg>
          <Seg dim={!c.ok}>{t('links.nOk', { n: t.num(c.ok) })}</Seg>
        </Segs>
      </SevBar>
    );
  const v = (
    <Verdict
      box={<CountBox n={t.num(c.broken)} label={t('links.broken')} aria={t(stopped ? 'links.brokenSoFar' : 'links.brokenAria', { n: nn(t, c.broken) })} ok={!c.broken} />}
      host={host}
      when={when}
      why={whyText(t, c, host, stopped)}
      bar={sevBar}
      actions={(
        <>
          <Button icon="redo" onClick={() => start(links.meta?.url || tab.url || host)}>{t('common.scanAgain')}</Button>
          <GearButton t={t} />
          <ExportMenu kind="links" />
        </>
      )}
    />
  );

  // the cap set in Scan settings was reached
  const limitCard = links.notQueued > 0 && (
    <div className="limit">
      <p>
        <b>{t('links.limitFirst', { n: t.num(c.total) })}</b>
        {' '}{t('links.limitMore', { n: nn(t, links.notQueued) })}
      </p>
      <Button popovertarget="settings">{t('links.settings')}</Button>
    </div>
  );
  if (clean) {
    const body = (
      <>
        {limitCard}
        <div className="clean">
          <span className="ok"><Icon name="check" /></span>
          <div>
            <h2>{t(stopped ? 'links.cleanTitleStopped' : 'links.cleanTitle')}</h2>
            <p>{stopped ? t('links.cleanTextStopped', { n: nn(t, c.total) }) : t('links.cleanText', { n: nn(t, Math.max(c.crawled, 1)) })}</p>
          </div>
        </div>
        {showOk
          ? <><TableHead t={t} />{linkRows(c.sorted)}{moreRows(c.total)}</>
          : <button type="button" className="more" onClick={() => setShowOk(true)}><Icon name="chev" />{t('links.okShow', { n: nn(t, c.total) })}</button>}
      </>
    );
    return panes(<>{v}{err}</>, body);
  }

  const src = links.source;
  const srcText = src === 'list' ? t('links.srcList') : src === 'sitemap' ? t('links.srcSitemap', { host }) : t('links.srcCrawl', { host });
  const pagesChecked = links.siteSecurity?.pagesChecked || 0;
  const srcline = (
    <>
      <div className="srcline">
        <span>{srcText} · {t('links.upTo')}</span>
        <Button variant="ghost" popovertarget="settings">{t('links.changeSource')}</Button>
      </div>
      {pagesChecked > 0 && (
        <div className="srcline">
          <a href="#site" onClick={(e) => { e.preventDefault(); go('site'); }}>{t('links.siteCheck', { n: nn(t, pagesChecked) })} <Icon name="right" /></a>
        </div>
      )}
    </>
  );
  const chips = [
    { id: 'issues', label: t('links.fIssues'), count: t.num(c.broken + c.redirects) },
    { id: 'broken', label: t('links.fBroken'), count: t.num(c.broken) },
    { id: 'redirects', label: t('links.fRedirects'), count: t.num(c.redirects) },
    { id: 'external', label: t('links.fExternal'), count: t.num(c.external) },
    { id: 'all', label: t('links.fAll'), count: t.num(c.total) },
  ];
  const tools = (
    <div className="ltools">
      <Chips label={t('links.filter')} items={chips} value={filter}
        onChange={(id) => { setFilter(id); setRowsMax(ROWS_STEP); }} />
      <input className="search" type="search" value={q} placeholder={t('links.search')} aria-label={t('links.search')}
        onChange={(e) => { setQ(e.target.value); setRowsMax(ROWS_STEP); }} />
    </div>
  );
  const table = (
    <>
      <h2 className="sr">{t('links.listTitle')}</h2>
      {limitCard}
      <TableHead t={t} />
      {linkRows(shown)}
      {showOk && linkRows(okRows, shown.length)}
      {!list.length && !okFold && <p className="lnk-none t3">{t('links.noMatch')}</p>}
      {moreRows(list.length)}
      {okFold}
      <div className="foot">
        <span>{t('links.foot')}</span>
        <a href="#security" onClick={(e) => { e.preventDefault(); go('security'); }}>{t('links.seeGrade')}</a>
      </div>
    </>
  );
  return panes(<>{v}{err}{srcline}{tools}</>, table);
}

