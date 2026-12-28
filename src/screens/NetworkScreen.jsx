// Network Inspector (view 'network'). Data: useApp().network. Response headers tied to an issue of the security report link to it.
import { Fragment, useState } from 'react';
import { useApp, relPath, hostOf, isIssue } from '../state';
import { Button, CopyButton, Chips, Dot, Icon, Notice, FieldMessage } from '../components/ui';
import { useT } from '../utils/i18n.js';
import '../styles/screens/links.css';

const GROUP = { main_frame: 'document', sub_frame: 'document', script: 'script', xmlhttprequest: 'xhr', image: 'image' };
const TYPES = ['all', 'document', 'script', 'xhr', 'image', 'other'];
const TYPE_KEY = { all: 'net.tAll', document: 'net.tDocument', script: 'net.tScript', xhr: 'net.tXhr', image: 'net.tImage', other: 'net.tOther' };
const groupOf = (l) => GROUP[l.type] || 'other';
const typeName = (l) => (GROUP[l.type] === 'document' ? 'document' : l.type === 'xmlhttprequest' ? 'xhr' : l.type || 'other');
const bare = (h) => String(h || '').replace(/^www\./i, '').toLowerCase();
const headersOf = (l) => (l.responseHeaders || []).map((h) => ({ name: String(h.name).toLowerCase(), value: h.value ?? '' }));
const sizeOf = (l) => {
  const v = headersOf(l).find((h) => h.name === 'content-length')?.value;
  return v != null && v !== '' && !Number.isNaN(+v) ? +v : null;
};
const shq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
const curlOf = (l) => `curl -i ${l.method && l.method !== 'GET' ? `-X ${l.method} ` : ''}${shq(l.url)}`;
// cookie values stay out of the screen: "session_id=•••; Path=/"
const maskCookie = (v) => v.replace(/^([^=;]+=)[^;]*/, '$1•••');

function NetPath({ url, host }) {
  const h = hostOf(url);
  if (!h || bare(h) === bare(host)) return relPath(url, h);
  const p = relPath(url, '');
  return <><span className="ext">{h}</span>{p.slice(h.length) || '/'}</>;
}

function NetRow({ l, host, issues, open, onToggle }) {
  const t = useT();
  const { go } = useApp();
  const err = l.statusCode === 'ERR' || !l.statusCode;
  const col = err || l.statusCode >= 400 ? '--sev-critical' : l.statusCode >= 300 ? '--sev-low' : '--success';
  const size = sizeOf(l);
  const kb = size == null ? '—' : size < 1024 ? t('net.bytes', { n: size }) : t('net.kb', { n: t.num(Math.round(size / 102.4) / 10) });
  const fo = [l.method, typeName(l), size != null && kb, err && l.error].filter(Boolean).join(' · ');
  const hs = headersOf(l);
  const toIssue = (f) => f && (
    <a href="#security" className="issue" onClick={(e) => { e.preventDefault(); go('security', f.id); }}>{f.copy?.title || f.title}</a>
  );
  // header -> issue: by header name, Set-Cookie by cookie name; for the page itself also the headers it doesn't send
  const issueFor = (h) => (h.name === 'set-cookie'
    ? issues.find((f) => f.cookieName && h.value.split('=')[0].trim() === f.cookieName)
    : issues.find((f) => f.header === h.name));
  const names = new Set(hs.map((h) => h.name));
  const missing = groupOf(l) === 'document' && bare(hostOf(l.url)) === bare(host)
    ? [...new Map(issues.filter((f) => f.header && !names.has(f.header)).map((f) => [f.header, f])).values()]
    : [];
  return (
    <>
      <button type="button" className="lrow nrw" aria-expanded={open} onClick={onToggle}>
        <span className="st" style={{ '--c': `var(${col})` }}><Dot c={col} />{err ? t('links.err') : l.statusCode}</span>
        <span className="lpath"><span className="p"><NetPath url={l.url} host={host} /></span><span className="s fo">{fo}</span></span>
        <span className="nm-m mono">{l.method}</span>
        <span className="nm-t">{typeName(l)}</span>
        <span className="ltime">{kb}</span>
        {/* The engine records no request duration yet (webRequest onCompleted only); onBeforeRequest timing would fill `duration` */}
        <span className="ltime">{Number.isFinite(l.duration) ? t('links.ms', { n: t.num(Math.round(l.duration)) }) : '—'}</span>
        <Icon name="lchev" />
      </button>
      {open && (
        <div className="lx">
          <h4>{t('net.headers')}</h4>
          {hs.length || missing.length ? (
            <dl className="kv hdrs">
              {hs.map((h, i) => (
                <Fragment key={i}>
                  <dt>{h.name}</dt>
                  <dd>{h.name === 'set-cookie' ? maskCookie(h.value) : h.value} {toIssue(issueFor(h))}</dd>
                </Fragment>
              ))}
              {missing.map((f) => (
                <Fragment key={f.header}>
                  <dt>{f.header}</dt>
                  <dd className="t3">{t('net.notSent')} {toIssue(f)}</dd>
                </Fragment>
              ))}
            </dl>
          ) : <p>{err && l.error ? l.error : t('net.noHeaders')}</p>}
          <div className="toolbar net-copy">
            <CopyButton text={() => curlOf(l)} label={t('net.copyCurl')} />
            {hs.length > 0 && <CopyButton text={() => hs.map((h) => `${h.name}: ${h.value}`).join('\n')} label={t('net.copyHeaders')} />}
          </div>
        </div>
      )}
    </>
  );
}

export default function NetworkScreen() {
  const t = useT();
  const { network, security, tab, go } = useApp();
  const [type, setType] = useState('all');
  const [opened, setOpened] = useState(null); // Set of open ids; null = the first row is open
  const host = network.targetHost || security.meta?.host || tab.host;
  const target = security.meta?.url || tab.url || (host ? `https://${host}/` : '');
  const logs = [...network.logs].reverse(); // load order, like DevTools (the hook keeps newest first)
  // issues of the security report of this site (findings carry header / cookieName)
  const issues = security.meta?.host && bare(security.meta.host) === bare(host) ? security.findings.filter(isIssue) : [];
  const counts = Object.fromEntries(TYPES.map((k) => [k, k === 'all' ? logs.length : logs.filter((l) => groupOf(l) === k).length]));
  const shown = type === 'all' ? logs : logs.filter((l) => groupOf(l) === type);
  const first = shown[0]?.id;
  const isOpen = (l) => (opened ? opened.has(l.id) : l.id === first);
  const toggle = (l) => setOpened((o) => {
    const next = new Set(o || (first ? [first] : []));
    if (next.has(l.id)) next.delete(l.id); else next.add(l.id);
    return next;
  });
  const bytes = shown.reduce((sum, l) => sum + (sizeOf(l) || 0), 0);
  const kb = t.num(Math.round(bytes / 1024));
  const n = shown.length >= 1000 ? t.num(shown.length) : shown.length;
  return (
    <section className="page wide net">
      <a className="back" href="#security" onClick={(e) => { e.preventDefault(); go('security'); }}><Icon name="left" />{t('common.backToReport')}</a>
      <h1>{t('menu.network')}</h1>
      <p className="lead">{target ? t('net.lead', { url: target }) : t('net.leadNone')}</p>
      <div className="ntools">
        <Button onClick={() => network.toggle(target)}>
          {network.enabled && <i className="rec" aria-hidden="true" />}{network.enabled ? t('net.pause') : t('net.start')}
        </Button>
        <Button onClick={network.clear} disabled={!logs.length}>{t('net.clear')}</Button>
        <Chips label={t('net.type')} value={type} onChange={setType}
          items={TYPES.filter((k) => k === 'all' || k === type || counts[k]).map((k) => ({ id: k, label: t(TYPE_KEY[k]), count: t.num(counts[k]) }))} />
      </div>
      {network.error && <FieldMessage kind="err">{t(network.error, { host })}</FieldMessage>}
      {shown.length ? (
        <div className="ltable">
          <div className="lt-head nrw">
            <span>{t('net.hStatus')}</span><span>{t('net.hUrl')}</span><span>{t('net.hMethod')}</span><span>{t('net.hType')}</span>
            <span className="r">{t('net.hSize')}</span><span className="r">{t('net.hTime')}</span>
          </div>
          {shown.map((l) => <NetRow key={l.id} l={l} host={host} issues={issues} open={isOpen(l)} onToggle={() => toggle(l)} />)}
          <div className="foot"><span>{host ? t('net.foot', { n, kb, host }) : t('net.footAll', { n, kb })}</span></div>
        </div>
      ) : (
        <Notice>{network.enabled ? t('net.emptyOn', { host: host || '' }) : t('net.emptyOff')}</Notice>
      )}
    </section>
  );
}
