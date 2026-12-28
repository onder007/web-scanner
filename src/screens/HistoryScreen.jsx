// History (view 'history'): past scans grouped by site. Rescan comparison: go('diff', scanId).
import { Button, GradeBox, Icon } from '../components/ui';
import { useApp, useHistory } from '../state';
import { useT } from '../utils/i18n.js';
import { compare, countsOf, groupBySite, previousOf, sevList, shortWhen } from './history/util.js';
import '../styles/screens/history.css';

function DiffChip({ e, prev, t }) {
  const d = compare(e, prev);
  const since = shortWhen(prev.date, e.date, t);
  const changed = d.fixed.length || d.added.length || prev.grade !== e.grade;
  if (!changed) return <span className="dchip"><span className="t3">{t('hist.noChange', { when: since })}</span></span>;
  const parts = [];
  if (d.fixed.length) parts.push(<span key="f" className="up">{t('hist.fixed', { n: d.fixed.length })}</span>);
  if (d.added.length) parts.push(<span key="a" className="new">{t('hist.new', { n: d.added.length })}</span>);
  parts.push(<span key="g">{prev.grade !== e.grade
    ? t('hist.gradeSince', { from: prev.grade, to: e.grade, when: since })
    : t('hist.since', { when: since })}</span>);
  return <span className="dchip">{parts.flatMap((p, i) => (i ? [<span key={'s' + i}>·</span>, p] : [p]))}</span>;
}

function SecurityRow({ e, prev, action, t }) {
  const c = countsOf(e);
  const issues = c.issues ? t('hist.issues', { n: c.issues, list: sevList(c, t) }) : t('hist.noIssues');
  return (
    <div className="hrow">
      <GradeBox grade={e.grade || '?'} className="g40" />
      <span className="hcell">
        <span className="h">{t('hist.securityScan')}</span>
        <span className="m">{t.when(e.date)} · {issues}</span>
        {prev && <DiffChip e={e} prev={prev} t={t} />}
      </span>
      {action}
    </div>
  );
}

function LinkRow({ e, action, t }) {
  const c = e.counts || {};
  const parts = [t.when(e.date), t('hist.checked', { n: t.num(c.total) }),
    c.broken ? t('hist.broken', { n: t.num(c.broken) }) : t('hist.noBroken')];
  if (c.redirects) parts.push(t('hist.redirects', { n: c.redirects }));
  return (
    <div className="hrow">
      <span className="g40 lnk"><Icon name="link" /></span>
      <span className="hcell"><span className="h">{t('hist.linkScan')}</span><span className="m">{parts.join(' · ')}</span></span>
      {action}
    </div>
  );
}

function Site({ host, entries, app, t, onDelete }) {
  const { security, links, go } = app;
  const latestSec = entries.find((x) => x.type === 'security');
  const latestLnk = entries.find((x) => x.type === 'links');
  const act = (label, onClick) => <span className="toolbar"><Button onClick={onClick}>{label}</Button></span>;
  // The open report when it is that scan; older scans open their saved issue list (#diff/<id>).
  const isCurrent = (e) => (e.type === 'security'
    ? e === latestSec && security.hasReport && security.meta?.host === host
    : e === latestLnk && links.results.length > 0 && links.meta?.host === host);
  const rescan = () => { security.start(latestSec?.url || entries[0].url); go('security'); };
  return (
    <div className="site">
      <div className="site-h">
        <h2>{host}</h2>
        <span className="t3">{t('hist.scans', { n: entries.length })}</span>
        <Button icon="redo" onClick={rescan}>{t('common.scanAgain')}</Button>
        <Button variant="ghost" icon="trash" aria-label={t('hist.deleteSite', { host })} title={t('hist.deleteSite', { host })}
          onClick={() => onDelete(entries.map((x) => x.id))}>
          <span className="hide-xs">{t('hist.delete')}</span>
        </Button>
      </div>
      {entries.map((e) => {
        if (e.type === 'links') {
          return <LinkRow key={e.id} e={e} t={t} action={isCurrent(e) && act(t('hist.openReport'), () => go('links'))} />;
        }
        const prev = previousOf(e, entries);
        const d = prev && compare(e, prev);
        const changed = d && (d.fixed.length || d.added.length || prev.grade !== e.grade);
        // past scans open their saved report (the diff view without changes lists the saved issues)
        const action = changed ? act(t('hist.seeChanges'), () => go('diff', e.id))
          : act(t('hist.openReport'), () => (isCurrent(e) ? go('security') : go('diff', e.id)));
        return <SecurityRow key={e.id} e={e} prev={prev} t={t} action={action} />;
      })}
    </div>
  );
}

export default function HistoryScreen() {
  const t = useT();
  const app = useApp();
  const { tab, security, go } = app;
  const hist = useHistory('all');

  if (hist.loading && !hist.items.length) return <section className="page"><h1>{t('hist.title')}</h1></section>;

  if (!hist.items.length) {
    const scanTab = () => {
      if (!tab.url) { go('home'); return; }
      security.start(tab.url);
      go('security');
    };
    return (
      <section className="page">
        <h1>{t('hist.title')}</h1>
        <div className="empty">
          <h2>{t('hist.emptyTitle')}</h2>
          <p>{t('hist.emptyText')}</p>
          <div className="toolbar">
            <Button variant="primary" size="lg" onClick={scanTab}>{t('common.scanThisSite')}</Button>
            {tab.host && <span className="t3 sm mono">{tab.host}</span>}
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="page">
      <h1>{t('hist.title')}</h1>
      <p className="lead">{t('hist.lead')}</p>
      {groupBySite(hist.items).map((s) => (
        <Site key={s.host} host={s.host} entries={s.entries} app={app} t={t} onDelete={hist.remove} />
      ))}
      <div className="foot">
        <span>{t('hist.foot')}</span>
        <span><Button icon="trash" onClick={hist.clear}>{t('hist.deleteAll')}</Button></span>
      </div>
    </section>
  );
}
