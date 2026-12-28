// The client report paper, drawn from a buildReport() model in the model's language.
// Used by the Client report preview (ReportScreen) and by report.html (print page).
import { GradeBox, SevBar, SevText, sevParts, Dot } from '../components/ui';
import { sevVar } from '../state/findings.js';
import { makeT } from '../utils/i18n.js';

const longDate = (lang, iso) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString(lang === 'tr' ? 'tr-TR' : 'en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
};

function Item({ it, n, pt }) {
  return (
    <li>
      <span className="n">{n}.</span>
      <span className="t">{it.title}</span>
      <span className="k sl" title={it.slug}>{it.slug}</span>
      <span className="s"><Dot c={sevVar(it.sev)} />{pt('sev.' + it.sev)}</span>
      {it.evidence && <span className="k">{it.evidence}</span>}
      {it.fix && <pre className="fx">{it.fix}</pre>}
    </li>
  );
}

/** inApp: the preview inside the app, whose page already has an h1 (headings one level down). */
export default function Paper({ model: m, label, inApp = false }) {
  const pt = makeT(m.lang);
  const H1 = inApp ? 'h2' : 'h1';
  const H2 = inApp ? 'h3' : 'h2';
  const by = m.agency || 'Web Scanner';
  return (
    <article className="paper" aria-label={label}>
      <div className="p-head">
        {m.logo
          ? <span className="p-logo img"><img src={m.logo} alt="" /></span>
          : <span className="p-logo" aria-hidden="true">{m.initials}</span>}
        <div className="p-org"><b>{by}</b><span>{pt('report.websiteCheck')}</span></div>
        <span className="t3 num p-date">{longDate(m.lang, m.date)}</span>
      </div>
      <H1 className="p-h1">{pt('report.heading')}</H1>
      <p className="p-sub"><span>{m.host}</span>{m.client && <span className="pf">{pt('report.preparedFor', { client: m.client })}</span>}</p>
      <div className="p-grade">
        <GradeBox grade={m.grade} />
        <p>
          <b>{m.issues ? pt('report.gradeLine', { grade: m.grade, n: m.issues }) : pt('report.gradeClean', { grade: m.grade })}</b>
          {m.why && ' ' + m.why}
        </p>
        <SevBar parts={sevParts(m.counts)}><SevText counts={m.counts} t={pt} /></SevBar>
      </div>
      {m.first.length > 0 && (
        <>
          <H2 className="p-h2">{pt('report.first')}</H2>
          <ol className="p-list">{m.first.map((it, i) => <Item key={i} it={it} n={i + 1} pt={pt} />)}</ol>
        </>
      )}
      {m.then.length > 0 && (
        <>
          <H2 className="p-h2">{pt('report.then')}</H2>
          <ol className="p-list">{m.then.map((it, i) => <Item key={i} it={it} n={i + 1 + m.first.length} pt={pt} />)}</ol>
        </>
      )}
      {!m.first.length && <p className="t2 p-clean">{pt('report.clean')}</p>}
      {m.links && (
        <>
          <H2 className="p-h2">{pt('report.incLinks')}</H2>
          <p className="t2">{m.links.line}</p>
          {m.links.rows.length > 0 && (
            <ol className="p-list">
              {m.links.rows.map((l, i) => (
                <li key={i}>
                  <span className="n">{i + 1}.</span>
                  <span className="t mono p-url">{l.url}</span>
                  {l.on && <span className="k">{pt('report.on')} {l.on}</span>}
                  <span className="s p-st">{l.status}</span>
                </li>
              ))}
            </ol>
          )}
          {m.links.more > 0 && <p className="t3 p-more">{pt('report.more', { n: m.links.more })}</p>}
        </>
      )}
      <p className="p-foot">{pt(m.agency ? 'report.foot' : 'report.footSelf', { agency: by, when: pt.when(m.date, { year: true }) })}</p>
    </article>
  );
}
