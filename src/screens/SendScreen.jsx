// Send to developer: plain-text summary (view 'send').
// Prose wraps at 72 columns like an email; code lines are kept whole.
import { useMemo, useState } from 'react';
import { CopyButton, Icon, Segmented } from '../components/ui';
import { useApp } from '../state';
import { getFindingCopy } from '../utils/findingCopy.js';
import { translateEvidence } from '../utils/findingTranslator.js';
import { makeT, useT } from '../utils/i18n.js';
import { gradeWhy, orderIssues, pickSnippet, PLATFORM_LABEL } from '../report/model.js';
import { slug } from '../state/findings.js';
import { sevList } from './history/util.js';
import '../styles/screens/history.css';

const SERVERS = ['nginx', 'apache', 'cloudflare'];

export function wrap(s, indent = 0, width = 72) {
  const lines = [];
  let cur = '';
  for (const w of s.split(' ')) {
    if (cur && (cur + ' ' + w).length > width - indent) { lines.push(cur); cur = w; } else cur = cur ? cur + ' ' + w : w;
  }
  lines.push(cur);
  return lines.map((x, i) => (i ? ' '.repeat(indent) : '') + x).join('\n');
}
const ind = (s, n) => s.split('\n').map((x) => ' '.repeat(n) + x).join('\n');

export function sendText({ findings, summary, host, date, platform, detected, ev, fix }, lang) {
  const t = makeT(lang);
  const { letterGrade, top, first, then } = orderIssues(findings);
  const when = t.when(date, { year: true });
  const out = [t('send.head', { host })];
  out.push(summary.issues
    ? t('send.gradeLine', { grade: letterGrade.grade, when, n: summary.issues, list: sevList(summary, t) })
    : t('send.gradeClean', { grade: letterGrade.grade, when }));
  const why = gradeWhy(letterGrade, top, lang, t);
  if (why) out.push(wrap(why));
  let n = 0;
  const one = (f) => {
    n += 1;
    out.push('', wrap(`${n}. ${getFindingCopy(f, lang).title}`, 3), `   ${slug(f)} · ${t('sev.' + f.severity)}`);
    if (ev && f.evidence) out.push('   ' + wrap(t('send.evidence', { text: translateEvidence(f.evidence, lang, f) }), 3));
    const s = fix && pickSnippet(f, platform, detected);
    if (s) out.push(`   ${t('send.fixLine', { platform: s.label, file: s.file })}`, ind(s.code, 5));
  };
  if (first.length) { out.push('', t('send.first')); first.forEach(one); }
  if (then.length) { out.push('', t('send.then')); then.forEach(one); }
  out.push('', wrap(t('send.foot')));
  return out.join('\n');
}

export default function SendScreen() {
  const t = useT();
  const { security } = useApp();
  const detected = security.platform.platform;
  const [plat, setPlat] = useState(detected);
  const [slang, setSlang] = useState(t.lang);
  const [ev, setEv] = useState(true);
  const [fix, setFix] = useState(true);
  const host = security.meta?.host || '';
  const date = security.meta?.finishedAt || security.meta?.startedAt || new Date().toISOString();
  const text = useMemo(() => (security.hasReport ? sendText({
    findings: security.findings, summary: security.summary, host, date, platform: plat, detected, ev, fix,
  }, slang) : ''), [security.hasReport, security.findings, security.summary, host, date, plat, detected, ev, fix, slang]);

  const back = <a className="back" href="#security"><Icon name="left" />{t('common.backToReport')}</a>;
  if (!security.hasReport) {
    return <section className="page">{back}<h1>{t('send.title')}</h1><div className="empty"><p>{t('report.noReport')}</p></div></section>;
  }
  const plats = [detected, ...SERVERS.filter((p) => p !== detected)];
  const reason = security.platform.reason?.[t.lang] || '';
  const lines = text.split('\n').length;

  return (
    <section className="page">
      {back}
      <h1>{t('send.title')}</h1>
      <p className="lead">{t('send.lead')}</p>
      <div className="sendbar sb-top">
        <Segmented kind="segc" label={t('send.fixFor')} value={plat} onChange={setPlat}
          items={plats.map((p) => ({ id: p, label: PLATFORM_LABEL[p] || p }))} />
        <Segmented kind="segc" label={t('send.textLang')} value={slang} onChange={setSlang}
          items={[{ id: 'en', label: 'English' }, { id: 'tr', label: 'Türkçe' }]} />
        <label className="cb"><input type="checkbox" checked={ev} onChange={(e) => setEv(e.target.checked)} />{t('send.ev')}</label>
        <label className="cb"><input type="checkbox" checked={fix} onChange={(e) => setFix(e.target.checked)} />{t('send.fix')}</label>
      </div>
      <p className="note sb-note">
        {reason}
        {plat !== detected && ' ' + t('send.fallback', { platform: PLATFORM_LABEL[plat], other: PLATFORM_LABEL[detected] || detected })}
      </p>
      <div className="sendbar">
        <CopyButton variant="primary" size="lg" text={text} label={t('send.copy')} />
        <span className="t3 num">{t('send.count', { lines: t.num(lines), chars: t.num(text.length) })}</span>
      </div>
      <pre className="plain" tabIndex={0} aria-label={t('send.textLabel')}>{text}</pre>
    </section>
  );
}
