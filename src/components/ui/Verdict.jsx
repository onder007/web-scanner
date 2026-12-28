// Report header (.verdict) and its parts.
//
// <Verdict box={<GradeBox grade="C" />} host="www.example.com" when={t.when(date)}
//   why={<>...<button onClick=...>turn on HTTPS</button>.</>}
//   bar={<SevBar parts={sevParts(summary)}><SevText counts={summary} /></SevBar>}
//   actions={<>...buttons...</>} />
// <CountBox n={7} label={t('links.broken')} aria={t(...)} />  for link scans (number instead of a grade)
import { useT } from '../../utils/i18n.js';
import { SEV_ORDER, sevVar, tintVar } from '../../state/findings.js';

// Grade letter -> band color token
export const GRADE_BAND = { 'A+': '--grade-a', A: '--grade-a', B: '--grade-b', C: '--grade-c', D: '--grade-d', F: '--grade-f' };
export const gradeBand = (g) => GRADE_BAND[g] || '--text-3';

export function Verdict({ box, host, title, tag, when, why, bar, actions, label }) {
  const t = useT();
  return (
    <section className="verdict" aria-label={label || t('common.result')}>
      {box}
      <div className="v-top">
        {/* the report's host is the screen's h1 (Security, Whole site, Links) */}
        <h1 className="host" title={title || host}>{host}</h1>
        <span className="when">{tag}{when}</span>
      </div>
      <p className="why">{why}</p>
      {bar}
      <div className="v-act toolbar">{actions}</div>
    </section>
  );
}

/** 56px grade box (className="g40" for the 40px history variant). */
export function GradeBox({ grade, className = 'grade' }) {
  const t = useT();
  return (
    <div className={className} style={{ '--band': `var(${gradeBand(grade)})` }} role="img" aria-label={t('common.grade', { grade })}>
      {grade}
    </div>
  );
}

/** Count in the grade slot: <b>7</b><small>broken</small>; ok = green zero. */
export function CountBox({ n, label, aria, ok }) {
  return (
    <div className="grade count" role="img" aria-label={aria}>
      <b className={ok ? 'num ok' : 'num'}>{n}</b><small>{label}</small>
    </div>
  );
}

export const Dot = ({ c, style }) => <i className="dot" style={{ '--c': `var(${c})`, ...style }} />;

/** Severity label: dot + text (no fixed width). tinted = the pill used in the detail head. */
export function SevLabel({ sev, tinted }) {
  const t = useT();
  if (!tinted) return <span className="sc"><Dot c={sevVar(sev)} />{t('sev.' + sev)}</span>;
  return (
    <span className="slab" style={{ '--c': `var(${sevVar(sev)})`, '--tint': `var(${tintVar(sev)})` }}>
      <Dot c={sevVar(sev)} />{t('sev.' + sev)}
    </span>
  );
}

/** 8px stacked bar + text below. parts: [[count, '--token'], ...]; zero parts are dropped. */
export function SevBar({ parts, children }) {
  return (
    <div className="sev">
      <span className="bar" aria-hidden="true">
        {parts.filter((p) => p[0]).map((p, i) => <i key={i} style={{ flex: p[0], background: `var(${p[1]})` }} />)}
      </span>
      {children}
    </div>
  );
}

/** Severity counts -> bar parts, worst first. Empty counts give one green part (nothing to fix). */
export function sevParts(counts = {}) {
  const parts = SEV_ORDER.map((k) => [counts[k] || 0, sevVar(k)]).filter((p) => p[0]);
  return parts.length ? parts : [[1, '--success']];
}

/** One line of segments that only breaks at the "·" separators. */
export const Segs = ({ children }) => <span className="sl num"><span>{children}</span></span>;
export const Seg = ({ dot, dim, children }) => (
  <span className={dim ? 'sc t3' : 'sc'}>{dot && <Dot c={dot} />}{children}</span>
);

/** "3 medium · 5 low" in severity order; zeros stay in place, dimmed and without a dot. tr: optional t of another language. */
export function SevText({ counts = {}, t: tOverride }) {
  const tHook = useT();
  const t = tOverride || tHook;
  return (
    <Segs>
      {SEV_ORDER.map((k) => (counts[k]
        ? <Seg key={k} dot={sevVar(k)}>{counts[k]} {t('sevw.' + k)}</Seg>
        : <Seg key={k} dim>0 {t('sevw.' + k)}</Seg>))}
    </Segs>
  );
}
