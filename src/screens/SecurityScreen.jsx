// Security report (view 'security' once a report exists) and Whole site (view 'site'):
// verdict, scope and area chips, then two panes at >= 760px and inline details below that.
import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button, CodeBlock, CopyButton, CountBox, FieldMessage, GradeBox, Group, Icon, IconButton,
  NoteRow, Notice, Progress, Row, Seg, Segmented, Segs, SevBar, SevLabel, SevText, Chips, Verdict, sevParts,
} from '../components/ui';
import ExportMenu from '../components/ExportMenu.jsx';
import { useApp, AREAS, areaOf, sevVar, slug, relPath, checkTarget, useFixPlatform } from '../state';
import { useT } from '../utils/i18n.js';
import { getFindingCopy } from '../utils/findingCopy.js';
import { getFixSnippets, pickPlatform } from '../security/fixSnippetsEngine.js';
import { buildReport, evidenceRows, detectedServer, crawledPages, siteFindings } from './security/model.js';
import '../styles/screens/security.css';

/** Fills {name} placeholders that t() left open with elements: rich("Start with: {link}.", { link: <button/> }). */
function rich(text, parts) {
  return text.split(/\{(\w+)\}/).map((s, i) => (i % 2 ? <Fragment key={i}>{parts[s] ?? `{${s}}`}</Fragment> : s));
}

const scrollToRow = (id) => requestAnimationFrame(() => {
  document.querySelector(`[data-sel="${CSS.escape(id)}"]`)?.scrollIntoView({ block: 'nearest' });
});

// ── report actions (verdict toolbar) ────────────────────────────────────────
function Actions({ onAgain, clean }) {
  const t = useT();
  const { go } = useApp();
  return (
    <>
      <Button icon="redo" onClick={onAgain}>{t('common.scanAgain')}</Button>
      {/* below 560px there is no room for four buttons: Other site moves to the menu (Scan another site) */}
      <Button className={clean ? undefined : 'hide-sm'} onClick={() => go('home')}>{t('common.otherSite')}</Button>
      {!clean && <Button href="#send" icon="send"><span className="hide-sm">{t('sec.send')}</span><span className="show-sm">{t('sec.sendShort')}</span></Button>}
      <ExportMenu kind="security" />
    </>
  );
}

/** This page | Whole site. */
function Scope({ site, pages }) {
  const t = useT();
  const { go } = useApp();
  const count = pages ? t('sec.nPages', { n: pages }) : undefined;
  return (
    <Segmented
      kind="scope" label={t('sec.scope')} value={site ? 'site' : 'page'}
      items={[
        { id: 'page', label: t('sec.thisPage'), onClick: () => go('security') },
        { id: 'site', label: t('sec.wholeSite'), count, onClick: () => go('site') },
      ]}
    />
  );
}

// ── grade line ──────────────────────────────────────────────────────────────
function whyLine(t, r, { site, pagesChecked, onTop }) {
  const pages = t('sec.nPages', { n: pagesChecked });
  if (r.grade === 'N/A') return t('sec.why.na');
  if (!r.top) {
    if (site) return t('site.cleanWhy', { grade: r.grade, pages });
    return r.passed.length ? t('sec.why.clean', { grade: r.grade, n: r.passed.length }) : t('sec.why.cleanNone', { grade: r.grade });
  }
  const label = r.cappedBy === 'https' ? t('sec.why.httpsLink') : r.cappedBy === 'https-redirect' ? t('sec.why.redirectLink') : midSentence(r.top.copy.title, t.lang);
  const link = <button type="button" onClick={onTop}>{label}</button>;
  const n = r.issues.length;
  if (site) {
    const k = r.issues.filter((f) => f.siteLevel || (f.pageCount || 1) >= pagesChecked).length;
    if (k && pagesChecked > 1) return rich(t(k === 1 ? 'site.whyOne' : 'site.why', { k, n }), { link });
    return rich(t('site.whySome', { n, pages }), { link });
  }
  if (r.cappedBy === 'https') return rich(t('sec.why.https'), { link });
  if (r.cappedBy === 'https-redirect') return rich(t('sec.why.redirect'), { link });
  return rich(t('sec.why.issues', { grade: r.grade, n }), { link });
}

// "No rule limiting ..." -> "no rule limiting ..." after "Most important:"; keeps "HTTPS ..." and "CSP ..." as they are
const midSentence = (s, lang) => (/^.[a-zçğıöşü]/.test(s) ? s[0].toLocaleLowerCase(lang) + s.slice(1) : s);

const sevCounts = (issues) => Object.fromEntries(['critical', 'high', 'medium', 'low'].map((s) => [s, issues.filter((f) => f.severity === s).length]));

// ── detail ──────────────────────────────────────────────────────────────────
function impactOf(t, f, ctx, row) {
  if (!ctx.site) return f.copy.impact || (String(f.url).startsWith('dns://') ? '' : t('sec.nPages', { n: 1 }));
  if (f.siteLevel) return t('site.impactSite');
  const k = f.pageCount || f.pages?.length || 1;
  return k >= ctx.pagesChecked ? t('site.impactAll', { n: ctx.pagesChecked }) : t(row ? 'site.impactSomeRow' : 'site.impactSome', { k, n: ctx.pagesChecked });
}

function Pages({ f, ctx }) {
  const t = useT();
  const n = ctx.pagesChecked;
  const ps = f.pages || [];
  const list = (
    <>
      <ul className="pages">{ps.map((u) => <li key={u}><a href={u} target="_blank" rel="noopener noreferrer">{relPath(u, ctx.host)}</a></li>)}</ul>
      <div className="pg-copy"><CopyButton text={ps.join('\n')} label={t('site.copyList')} /></div>
    </>
  );
  // every page: fold the list (a real site has many pages); some pages: the list is the point, keep it open
  if (ps.length >= n) {
    return (
      <div className="dsec">
        <details className="pg">
          <summary>{t('site.onAll', { n })} <span className="sp">{t('site.showPages')}<Icon name="right" /></span></summary>
          {list}
        </details>
        {areaOf(f) !== 'scripts' && <p className="note">{t('site.sameSetting')}</p>}
      </div>
    );
  }
  return <div className="dsec"><h3>{t('site.onSome', { k: ps.length, n })}</h3>{list}</div>;
}

function Fix({ f, ctx }) {
  const t = useT();
  const snippets = useMemo(() => getFixSnippets(f) || [], [f]);
  const srv = ctx.server;
  const want = (p) => snippets.findIndex((s) => s.platform === p);
  const picked = ctx.picked[f.id];
  const cur = picked ?? [want(ctx.plat), srv ? want(srv.platform) : -1, 0].find((i) => i >= 0);
  const s = snippets[cur];
  const onDetected = s && srv && s.platform === srv.platform;
  const because = !onDetected ? ''
    : srv.server.includes('/') ? t('sec.selectedBecause', { platform: srv.label, server: srv.server }) + ' '
      : (ctx.platform?.reason?.[t.lang] || '') + ' ';
  return (
    <div className="dsec">
      <div className="fhead">
        <h3>{t('sec.fix')}</h3>
        {srv && snippets.some((x) => x.platform === srv.platform) && <span className="det"><Icon name="check12" />{t('sec.detected', { server: srv.server })}</span>}
      </div>
      {snippets.length > 1 && (
        <div className="plat" role="group" aria-label={t('sec.platform')}>
          {snippets.map((x, i) => (
            <button key={i} type="button" aria-pressed={i === cur} onClick={() => ctx.pick(f.id, i, x.platform)}>{x.label}</button>
          ))}
        </div>
      )}
      {s ? <CodeBlock path={s.file} code={s.code} /> : <p>{t('sec.noFix')} {f.recommendation}</p>}
      {s?.note && <p className="warn"><Icon name="alert" /><span>{s.note[t.lang] || s.note.en}</span></p>}
      <p className="note">{because}{t('sec.rescanNote')}</p>
    </div>
  );
}

function Detail({ f, inline, ctx }) {
  const t = useT();
  const idx = ctx.list.indexOf(f);
  const impact = impactOf(t, f, ctx, false);
  const head = !inline && (
    <>
      <div className="d-head">
        <h2 className="d-title">{f.copy.title}</h2>
        <span className="pos num">
          <IconButton icon="left" label={t('sec.prevKey')} disabled={idx <= 0} onClick={() => ctx.step(-1)} />
          {t('sec.pos', { i: idx + 1, n: ctx.list.length })}
          <IconButton icon="right" label={t('sec.nextKey')} disabled={idx >= ctx.list.length - 1} onClick={() => ctx.step(1)} />
        </span>
      </div>
      <div className="d-meta">
        <SevLabel sev={f.severity} tinted />
        <span>{t('area.' + areaOf(f))}{impact ? ` · ${impact}` : ''}</span>
        <span className="slug">{slug(f)}</span>
      </div>
    </>
  );
  return (
    <>
      {head}
      {ctx.site && (f.siteLevel ? <div className="dsec"><p className="note">{t('site.siteLevel')}</p></div> : <Pages f={f} ctx={ctx} />)}
      <div className="dsec">
        <h3>{t('sec.evidence')}</h3>
        <dl className="kv" style={{ '--c': `var(${sevVar(f.severity)})` }}>
          {evidenceRows(f, t).map(([k, v, bad]) => (
            // Long evidence prose stays plain; only a short value is highlighted
            <Fragment key={k}><dt>{t('sec.ev.' + k)}</dt><dd className={bad && v.length <= 40 ? 'bad' : undefined}>{v}</dd></Fragment>
          ))}
        </dl>
      </div>
      {f.copy.why && <div className="dsec"><h3>{t('sec.why')}</h3><p>{f.copy.why}</p></div>}
      <Fix f={f} ctx={ctx} />
    </>
  );
}

// ── notes, passed, footer ───────────────────────────────────────────────────
// The passing value ("v=spf1 -all") when it is short enough to show.
function passValue(f) {
  const v = String(f.evidence || '').split('\n')[0].replace(/^[A-Za-z ]{1,24} record:\s*/, '');
  return v && v.length <= 80 ? v : '';
}

function NotesGroup({ notes }) {
  const t = useT();
  if (!notes.length) return null;
  return (
    <Group title={t('sec.notes')} count={notes.length} sub={t('sec.notesSub')}>
      {notes.map((n) => <NoteRow key={n.id} title={n.copy.title || n.title} meta={n.title + (n.confidence === 'low' ? ` · ${t('sec.lowConf')}` : '')} />)}
    </Group>
  );
}

function PassedGroup({ passed, open }) {
  const t = useT();
  if (!passed.length) return null;
  return (
    <Group title={t('sec.passed')} count={passed.length} open={open}>
      {passed.map((p) => {
        const v = passValue(p);
        return <NoteRow key={p.id} pass title={p.copy.title || p.title} meta={v || p.title} mono={!!v} />;
      })}
    </Group>
  );
}

function checkedLine(t, stats) {
  const s = stats || {};
  return t('sec.checked', {
    list: [
      t('sec.nPages', { n: s.urlsAnalyzed || 1 }), t('sec.cHeaders', { n: s.headersChecked || 0 }),
      t('sec.cCookies', { n: s.cookiesChecked || 0 }), t('sec.cForms', { n: s.formsFound || 0 }),
    ].join(', '),
  });
}

function LinksLink() {
  const t = useT();
  const { go } = useApp();
  return <a href="#links" onClick={(e) => { e.preventDefault(); go('links'); }}>{t('sec.alsoLinks')}</a>;
}

// ── the report (This page, Whole site) ──────────────────────────────
/**
 * mode: 'page' | 'site'. findings carry `copy`.
 * notices: above the verdict; msg: right under it (scan errors). pagesChecked: Whole site only.
 * focus: finding id to open first (#security/<id>, e.g. from the Network Inspector).
 */
function Report({ focus, mode, findings, stats, host, when, platform, notices, msg, onAgain, scopePages, pagesChecked = 1 }) {
  const t = useT();
  const { wide } = useApp();
  const site = mode === 'site';
  const r = useMemo(() => buildReport(findings), [findings]);
  const server = useMemo(() => detectedServer(platform, findings), [platform, findings]);
  const [area, setArea] = useState('all');
  const [sel, setSel] = useState(() => (r.issues.some((f) => f.id === focus) ? focus : r.top?.id) || '');
  const [picked, setPicked] = useState({});
  const [plat, setPlat] = useFixPlatform();

  useEffect(() => { if (focus && r.issues.some((f) => f.id === focus)) { setSel(focus); setArea('all'); scrollToRow(focus); } }, [focus]); // eslint-disable-line react-hooks/exhaustive-deps
  // a rescan replaces the findings: fall back to the new top issue
  useEffect(() => { if (sel && !r.issues.some((f) => f.id === sel)) setSel(r.top?.id || ''); }, [r]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (area !== 'all' && !r.issues.some((f) => areaOf(f) === area)) setArea('all'); }, [r, area]);

  const list = area === 'all' ? r.issues : r.issues.filter((f) => areaOf(f) === area);
  const cur = r.issues.find((f) => f.id === sel) || list[0];

  const step = useCallback((d) => {
    const i = r.issues.indexOf(cur);
    const n = r.issues[i + d];
    if (!n) return;
    setSel(n.id);
    setArea('all');
    scrollToRow(n.id);
  }, [r, cur]);

  // j / k / c in the two-pane view (menu: Shortcuts)
  useEffect(() => {
    if (!wide) return undefined;
    const h = (e) => {
      if (e.metaKey || e.ctrlKey || e.altKey || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName) || e.target.isContentEditable) return;
      if (document.querySelector('dialog[open], [popover]:popover-open')) return;
      if (e.key === 'j') step(1);
      else if (e.key === 'k') step(-1);
      else if (e.key === 'c') document.querySelector('.pane.detail .code .cbar .btn')?.click();
    };
    addEventListener('keydown', h);
    return () => removeEventListener('keydown', h);
  }, [wide, step]);

  const onTop = () => { if (!r.top) return; setSel(r.top.id); setArea('all'); scrollToRow(r.top.id); };
  const ctx = {
    list: r.issues, step, site, pagesChecked, host, platform, server, plat, picked,
    pick: (id, i, p) => { setPicked((x) => ({ ...x, [id]: i })); setPlat(p); },
  };
  const clean = !r.issues.length;

  const verdict = (
    <Verdict
      box={<GradeBox grade={r.grade} />} host={host} title={host} when={when}
      why={whyLine(t, r, { site, pagesChecked, onTop })}
      bar={<SevBar parts={sevParts(sevCounts(r.issues))}><SevText counts={sevCounts(r.issues)} /></SevBar>}
      actions={<Actions onAgain={onAgain} clean={clean} />}
    />
  );

  if (clean) {
    const body = (
      <>
        <div className="clean">
          <span className="ok"><Icon name="check" /></span>
          <div>
            <h2>{t(site ? 'site.cleanTitle' : 'sec.cleanTitle')}</h2>
            <p>{site ? t('site.cleanText', { pages: t('sec.nPages', { n: pagesChecked }) }) : t('sec.cleanText')}</p>
          </div>
        </div>
        <PassedGroup passed={r.passed} open />
        <NotesGroup notes={r.notes} />
        <div className="foot">
          <span>{site ? t('site.checked', { pages: t('sec.nPages', { n: pagesChecked }) }) : checkedLine(t, stats)}</span>
          {!site && <LinksLink />}
        </div>
      </>
    );
    return (
      <>
        {notices}{verdict}{msg}
        {wide ? <div className="panes full"><div className="pane"><div className="ltable">{body}</div></div></div> : body}
      </>
    );
  }

  const counts = { all: r.issues.length };
  for (const f of r.issues) counts[areaOf(f)] = (counts[areaOf(f)] || 0) + 1;
  const chips = (
    <div className="chips">
      <Scope site={site} pages={scopePages} />
      <Chips
        label={t('sec.areaLabel')} value={area} onChange={setArea}
        items={['all', ...AREAS.filter((a) => counts[a])].map((a) => ({ id: a, label: t('area.' + a), count: counts[a] }))}
      />
    </div>
  );

  const row = (f) => {
    const impact = impactOf(t, f, ctx, true);
    const on = wide ? f === cur : f.id === sel;
    return (
      <Fragment key={f.id}>
        <Row
          sev={f.severity} title={f.copy.title} wide={wide} selected={on} data-sel={f.id}
          meta={`${t('sev.' + f.severity)} · ${t('area.' + areaOf(f))}${impact ? ` · ${impact}` : ''}`}
          onClick={() => setSel(!wide && sel === f.id ? '' : f.id)}
        />
        {on && !wide && <div className="inline"><Detail f={f} inline ctx={ctx} /></div>}
      </Fragment>
    );
  };
  const firstSet = new Set(r.first);
  const groups = [
    [t('sec.fixFirst'), list.filter((f) => firstSet.has(f)), t('sec.fixFirstSub')],
    [t('sec.then'), list.filter((f) => !firstSet.has(f)), t('sec.thenSub')],
  ].filter((g) => g[1].length);

  const listHtml = (
    <>
      {groups.map(([title, items, sub]) => (
        <Fragment key={title}>
          <h2 className="gh">{title} <span className="c num">{items.length}</span><span className="sub">{sub}</span></h2>
          {items.map(row)}
        </Fragment>
      ))}
      <NotesGroup notes={r.notes} />
      <PassedGroup passed={r.passed} />
      <div className="foot">
        <span>{site ? t('site.checked', { pages: t('sec.nPages', { n: pagesChecked }) }) : checkedLine(t, stats)}</span>
        <span>{t('sec.passive')}</span>
        {!site && <LinksLink />}
      </div>
    </>
  );

  return (
    <>
      {notices}{verdict}{msg}{chips}
      {wide ? (
        <div className="panes">
          <div className="pane list">{listHtml}</div>
          <div className="pane detail">{cur && <Detail key={cur.id} f={cur} ctx={ctx} />}</div>
          {/* short announcement on a row click or j/k, not the whole detail */}
          <p className="sr" role="status">{cur && t('sec.selStatus', { i: r.issues.indexOf(cur) + 1, n: r.issues.length, title: cur.copy.title })}</p>
        </div>
      ) : <div>{listHtml}</div>}
    </>
  );
}

// ── screens ─────────────────────────────────────────────────────────────────
export default function SecurityScreen() {
  const t = useT();
  const { security, links, tab, route } = useApp();
  const meta = security.meta || {};
  const host = meta.host || '';
  const url = meta.url || tab.url;
  // side panel: the user moved to another host; the old report stays and says whose it is
  const moved = tab.host && host && tab.host !== host && !checkTarget(tab.url).error;
  const notices = moved && (
    <Notice action={<Button variant="primary" onClick={() => security.start(tab.url)}>{t('common.scanThisSite')}</Button>}>
      {rich(t('sec.moved', { report: host }), { host: <b>{tab.host}</b> })}
    </Notice>
  );
  const msg = security.error
    ? <FieldMessage kind="err">{t(security.error, { host })}</FieldMessage>
    : security.status === 'cancelled' ? <FieldMessage kind="warn2">{t('sec.stopped')}</FieldMessage> : null;
  return (
    <Report
      mode="page" focus={route.arg} findings={security.findings} stats={security.stats} host={host}
      when={t.when(meta.finishedAt || meta.startedAt || security.findings[0]?.timestamp)}
      platform={security.platform} notices={notices} msg={msg}
      onAgain={() => security.start(url)} scopePages={crawledPages(links, host)}
    />
  );
}

/** Whole site: the security checks the link crawler ran on every internal page. */
export function SiteScreen() {
  const t = useT();
  const { security, links, tab, scanOptions, go, wide } = useApp();
  const host = security.meta?.host || links.meta?.host || tab.host;
  const url = security.meta?.url || links.meta?.url || tab.url;
  const own = !!host && links.meta?.host === host;
  const ss = own ? links.siteSecurity : null;
  const raw = useMemo(() => siteFindings(links, security, host), [links, security, host]);
  const done = !!raw;
  const running = own && (links.status === 'running' || links.status === 'paused');
  const findings = useMemo(() => (raw || []).map((f) => ({ ...f, copy: getFindingCopy(f, t.lang) })), [raw, t.lang]);
  const platform = useMemo(() => pickPlatform(findings.length ? findings : security.findings), [findings, security.findings]);
  // the crawl finds the pages; the engine runs the page checks on each one (links.siteSecurity)
  const crawl = () => links.start(url, { ...scanOptions, source: 'crawl', urls: [] });
  const err = links.error ? <FieldMessage kind="err">{t(links.error, { host })}</FieldMessage> : null;
  const pages = crawledPages(links, host);

  if (running) {
    const st = links.stats;
    return (
      <>
        <div className="site-scan">
          <Verdict
            box={<CountBox n={pages} label={t('site.pagesWord')} aria={t('sec.nPages', { n: pages })} />}
            host={host} title={host} when={t('site.scanning')}
            why={<Progress value={st.scannedUrls} max={Math.max(st.totalUrls, st.scannedUrls, 1)} label={t('site.progress')} />}
            bar={<div className="sev"><Segs><Seg><b className="t1">{t.num(st.scannedUrls)} / {t.num(st.totalUrls)}</b>&nbsp;{t('site.checkedWord')}</Seg></Segs></div>}
            actions={<Button icon="stop" onClick={links.stop}>{t('common.stop')}</Button>}
          />
        </div>
        <div className="chips"><Scope site pages={pages} /></div>
        {wide
          ? <div className="panes full1"><div className="pane"><p className="t3 sm site-note">{t('site.scanNote')}</p></div></div>
          : <p className="t3 sm site-note">{t('site.scanNote')}</p>}
      </>
    );
  }

  if (done) {
    const n = ss.pagesChecked;
    const msg = err || (links.status === 'stopped' ? <FieldMessage kind="warn2">{t('site.stopped', { pages: t('sec.nPages', { n }) })}</FieldMessage> : null);
    // site-level checks (DNS) passed on the single-page scan hold for every page
    const passed = security.meta?.host === host ? security.findings.filter((f) => f.kind === 'pass' && String(f.url).startsWith('dns://')) : [];
    return (
      <Report
        mode="site" findings={[...findings, ...passed]} host={host} pagesChecked={n} scopePages={n}
        when={t('site.when', { pages: t('sec.nPages', { n }), when: t.when(links.meta?.finishedAt || links.meta?.startedAt) })}
        platform={platform} msg={msg} onAgain={crawl}
      />
    );
  }

  // no link scan of this host yet: one clear next step
  const empty = (
    <div className="empty">
      <h2>{t('site.firstTitle')}</h2>
      <p>{t('site.firstText', { host })}</p>
      <div className="toolbar">
        <Button variant="primary" size="lg" onClick={crawl}>{t('site.firstBtn')}</Button>
        <Button size="lg" onClick={() => go('security')}>{t('site.back')}</Button>
      </div>
      {err}
      <p className="t3 sm">{t('site.firstNote')}</p>
    </div>
  );
  return (
    <>
      {security.hasReport && <PageVerdict />}
      <div className="chips"><Scope site /></div>
      {wide ? <div className="panes full1"><div className="pane">{empty}</div></div> : empty}
    </>
  );
}

/** The single-page verdict above the Whole site empty state (its link opens This page). */
function PageVerdict() {
  const t = useT();
  const { security, go } = useApp();
  const r = useMemo(() => buildReport(security.findings), [security.findings]);
  const host = security.meta?.host || '';
  const meta = security.meta || {};
  return (
    <Verdict
      box={<GradeBox grade={r.grade} />} host={host} title={host} when={t.when(meta.finishedAt || meta.startedAt)}
      why={whyLine(t, r, { site: false, pagesChecked: 1, onTop: () => go('security') })}
      bar={<SevBar parts={sevParts(sevCounts(r.issues))}><SevText counts={sevCounts(r.issues)} /></SevBar>}
      actions={<Actions onAgain={() => security.start(meta.url)} clean={!r.issues.length} />}
    />
  );
}
