// Rescan comparison (view 'diff', arg = history entry id).
// Saved scans keep { id, severity, category, title } per finding: rows show the plain title, severity, area and rule slug.
// A site's first scan has nothing to compare with: it shows that scan's saved issue list (History > Open report).
import { Button, GradeBox, Icon, SevBar, SevText, sevParts, Dot } from '../components/ui';
import { useApp, useHistory, areaOf, slug, sevVar, isIssue } from '../state';
import { calculateCompliance } from '../security/complianceEngine.js';
import { sortFindings } from '../security/findingsModel.js';
import { useT } from '../utils/i18n.js';
import { compare, copyOf, countsOf, findingFor, previousOf, sevList, shortWhen } from './history/util.js';
import '../styles/screens/history.css';

function DRow({ f, kind, t }) {
  return (
    <div className={kind === 'open' ? 'drow dim' : 'drow'}>
      {kind === 'fixed'
        ? <span className="ic ok"><Icon name="check" /></span>
        : <span className="ic"><Dot c={sevVar(f.severity)} /></span>}
      <span className="tt">{copyOf(f, t.lang).title}</span>
      <span className="mm" title={slug(f)}>{t('sev.' + f.severity)} · {t('area.' + areaOf(f))} · <span className="slug">{slug(f)}</span></span>
    </div>
  );
}

function Group({ title, items, kind, t, children }) {
  if (!items.length) return null;
  return (
    <div className="dgrp">
      <h2>{title} <span className="c num">{items.length}</span></h2>
      {items.map((f, i) => <DRow key={f.id + ':' + i} f={f} kind={kind} t={t} />)}
      {children}
    </div>
  );
}

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

export default function DiffScreen({ scanId }) {
  const t = useT();
  const { security, go } = useApp();
  const hist = useHistory('security', true);
  const back = <a className="back" href="#history"><Icon name="left" />{t('diff.back')}</a>;

  const e = hist.items.find((x) => x.id === scanId);
  const prev = e && previousOf(e, hist.items);
  // The open report is this site's: its actions apply; otherwise offer a fresh scan.
  const current = !!e && security.hasReport && security.meta?.host === e.host;
  const actions = e && (
    <div className="toolbar dact">
      {current
        ? <Button variant="primary" onClick={() => go('security')}>{t('diff.openLatest')}</Button>
        : <Button variant="primary" icon="redo" onClick={() => { security.start(e.url); go('security'); }}>{t('common.scanAgain')}</Button>}
      {current && <Button icon="send" onClick={() => go('send')}>{t('send.title')}</Button>}
      {current && <Button onClick={() => go('report')}>{t('report.title')}</Button>}
    </div>
  );
  if (!e) {
    if (hist.loading) return <section className="page">{back}</section>;
    return (
      <section className="page">{back}
        <div className="empty"><h2>{t('diff.missing')}</h2></div>
      </section>
    );
  }

  // the first scan of a site: its saved report (titles and severities; evidence and fixes aren't stored)
  if (!prev) {
    // counted as History and the diff count them (issueKeys); older entries without keys: their saved issues
    const issues = sortFindings(e.issueKeys ? e.issueKeys.map((k) => findingFor(k, e.findings)) : (e.findings || []).filter(isIssue));
    const counts = countsOf(e);
    return (
      <section className="page">
        {back}
        <h1>{t('diff.savedTitle', { host: e.host })}</h1>
        <p className="lead">{t('diff.savedLead', { now: t.when(e.date) })}</p>
        <div className="cmpg">
          <div><GradeBox grade={e.grade || '?'} /><p className="lbl">{shortWhen(e.date, e.date, t)}</p></div>
          <div className="dsumbox">
            <p className="dsum"><b>{cap(issues.length ? t('hist.issues', { n: issues.length, list: sevList(counts, t) }) : t('hist.noIssues'))}.</b></p>
            <SevBar parts={sevParts(counts)}><SevText counts={counts} /></SevBar>
          </div>
        </div>
        {actions}
        <Group title={t('diff.issues')} items={issues} kind="new" t={t} />
      </section>
    );
  }

  const d = compare(e, prev);
  const fixed = sortFindings(d.fixed.map((k) => findingFor(k, prev.findings)));
  const added = sortFindings(d.added.map((k) => findingFor(k, e.findings)));
  const open = sortFindings(d.open.map((k) => findingFor(k, e.findings)));
  const counts = countsOf(e);

  // Summary: "2 fixed, 1 new, grade C → B." + why the grade moved + the next thing to fix
  const parts = [];
  if (fixed.length) parts.push(t('hist.fixed', { n: fixed.length }));
  if (added.length) parts.push(t('hist.new', { n: added.length }));
  if (!parts.length) parts.push(t('diff.noChange'));
  parts.push(prev.grade !== e.grade ? t('diff.gradeChange', { from: prev.grade, to: e.grade }) : t('diff.gradeSame', { grade: e.grade }));
  const httpsOn = !!calculateCompliance(prev.findings || []).letterGrade.cappedBy && !calculateCompliance(e.findings || []).letterGrade.cappedBy;
  const next = sortFindings([...added, ...open])[0];
  const explain = [httpsOn && t('diff.httpsOn'), next ? t('diff.next', { title: copyOf(next, t.lang).title }) : t('diff.allFixed')]
    .filter(Boolean).join(' ');
  const cookieNote = httpsOn && added.some((f) => f.title === 'Cookie Missing Secure Flag');

  const now = t.when(e.date);
  const before = t.when(prev.date);

  return (
    <section className="page">
      {back}
      <h1>{t('diff.title', { host: e.host })}</h1>
      <p className="lead">{t('diff.lead', { now, before })}</p>
      <div className="cmpg">
        <div><GradeBox grade={prev.grade || '?'} /><p className="lbl">{shortWhen(prev.date, e.date, t)}</p></div>
        <span className="arrow"><Icon name="arrow" /></span>
        <div><GradeBox grade={e.grade || '?'} /><p className="lbl">{shortWhen(e.date, e.date, t)}</p></div>
        <div className="dsumbox">
          <p className="dsum"><b>{cap(parts.join(', '))}.</b> {explain}</p>
          <SevBar parts={sevParts(counts)}><SevText counts={counts} /></SevBar>
        </div>
      </div>
      {actions}
      <Group title={t('diff.fixed')} items={fixed} kind="fixed" t={t} />
      <Group title={t('diff.new')} items={added} kind="new" t={t}>
        {cookieNote && <p className="note">{t('diff.cookieNote')}</p>}
      </Group>
      <Group title={t('diff.open')} items={open} kind="open" t={t} />
    </section>
  );
}
