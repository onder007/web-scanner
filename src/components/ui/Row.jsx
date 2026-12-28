// Finding row: <button class="row"> dot, plain title (2 lines), meta line.
// wide (two panes): aria-current marks the selected row, no chevron.
// narrow: aria-expanded + chevron; render the inline detail right after the row: <div className="inline">...</div>
import Icon from './Icon.jsx';
import { Dot } from './Verdict.jsx';
import { sevVar } from '../../state/findings.js';

export default function Row({ sev, title, meta, selected, wide, onClick, ...rest }) {
  const state = wide ? { 'aria-current': !!selected } : { 'aria-expanded': !!selected };
  return (
    <button type="button" className="row" onClick={onClick} {...state} {...rest}>
      <Dot c={sevVar(sev)} />
      <span className="r-title">{title}</span>
      <span className="r-meta">{meta}</span>
      {!wide && <Icon name="chev" />}
    </button>
  );
}

/** Note or passed-check row (.nrow): grey dot or green check, title, mono meta. */
export function NoteRow({ pass, title, meta, mono }) {
  return (
    <div className="nrow">
      {pass ? <span className="ok"><Icon name="check" /></span> : <Dot c="--text-3" style={{ margin: '6px 4px 0' }} />}
      <span className="ntitle">{title}</span>
      {meta && <span className={mono ? 'r-meta mono' : 'r-meta'}>{meta}</span>}
    </div>
  );
}

/** Collapsible group (<details class="grp">) with "Title  count   sub" summary. */
export function Group({ title, count, sub, open, children }) {
  return (
    <details className="grp" open={open}>
      <summary className="gh"><Icon name="chev" />{title} <span className="c num">{count}</span>{sub && <span className="sub">{sub}</span>}</summary>
      {children}
    </details>
  );
}
