// Target bar + "What gets checked" (view 'home', and 'security' while no report exists or a scan runs):
// open-tab prefill, inline errors (security.error), permission note, scanning progress, "Find broken links".
import { useEffect, useRef, useState } from 'react';
import { Button, Icon, FieldMessage, Progress } from '../components/ui';
import { useApp, checkTarget, hasChrome } from '../state';
import { useT } from '../utils/i18n.js';
import '../styles/screens/home.css';

// The six steps of the progress list, in the order of "What gets checked".
const STEPS = ['https', 'headers', 'cookies', 'dns', 'files', 'scripts'];
// [plain question, technical names] per step; names in t() are translated, the rest are literal.
const CHECKS = {
  https: ['HTTP → HTTPS', 'Strict-Transport-Security'],
  headers: ['Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy'],
  cookies: ['HttpOnly', 'Secure', 'SameSite'],
  dns: ['SPF', 'DMARC'],
  files: ['.env', '.git/', 'home.c.sourceMaps', 'robots.txt', 'security.txt'],
  scripts: ['home.c.apiPaths', 'home.c.versions'],
};
// Engine log line (src/background.js runSecurityScan) -> step. First match wins, so HTTP->HTTPS beats "redirect".
// Matches the English log text; a step id on security_log events would make this exact.
const STEP_OF_LOG = [
  [/initializ|^Target:|Fetching page|Could not fetch|HTTP to HTTPS|mixed content/i, 'https'],
  [/security headers|server information|CORS|Firewall/i, 'headers'],
  [/cookie/i, 'cookies'],
  [/DNS records|SPF|DMARC/i, 'dns'],
  [/sensitive resources|source maps|robots\.txt|security\.txt/i, 'files'],
  [/technology|secrets|error trace|Subresource|tabnapping|meta tags|DOM|script|librar|redirect param|form security|SQL|XSS|Storage|postMessage|supply chain|endpoint|link analysis/i, 'scripts'],
];

/** { cur, done:Set } from the scan log: the latest step is current, every other step seen so far is done. */
export function scanSteps(logs) {
  const seen = [];
  let cur = 'https';
  for (const l of logs || []) {
    const hit = STEP_OF_LOG.find(([re]) => re.test(l?.message || ''));
    if (!hit) continue;
    cur = hit[1];
    if (!seen.includes(cur)) seen.push(cur);
  }
  return { cur, done: new Set(seen.filter((s) => s !== cur)) };
}

// The open tab as a scan target: a website becomes its origin, a browser page stays as it is (so it can be explained).
export const prefillOf = (url) => {
  if (!url) return '';
  try {
    const u = new URL(url);
    return /^https?:$/.test(u.protocol) ? `${u.origin}/` : url;
  } catch {
    return url;
  }
};

/** Host access already granted? null while unknown or outside the extension. */
export function useHostAccess() {
  const [granted, setGranted] = useState(null);
  useEffect(() => {
    if (!hasChrome || !chrome.permissions?.contains) return undefined;
    const check = () => chrome.permissions.contains({ origins: ['*://*/*'] }, (ok) => setGranted(!!ok));
    check();
    chrome.permissions.onAdded?.addListener(check);
    chrome.permissions.onRemoved?.addListener(check);
    return () => {
      chrome.permissions.onAdded?.removeListener(check);
      chrome.permissions.onRemoved?.removeListener(check);
    };
  }, []);
  return granted;
}

export default function HomeScreen() {
  const t = useT();
  const { security, tab, go, route } = useApp();
  const granted = useHostAccess();
  const prefill = prefillOf(tab.url) || security.meta?.url || '';
  const [value, setValue] = useState(prefill);
  const edited = useRef(false);
  const [asking, setAsking] = useState(false);

  // follow the open tab (side panel: tab switches and navigations) until the user types
  useEffect(() => { if (!edited.current) setValue(prefill); }, [prefill]);

  const running = security.status === 'running';
  const fieldValue = running ? security.meta?.url || value : value;
  const error = running ? '' : security.error;
  const bad = ['err.empty', 'err.invalid_url', 'err.chrome_page'].includes(error);
  const host = checkTarget(fieldValue).host || security.meta?.host || '';
  const fromTab = !!tab.url && fieldValue === prefillOf(tab.url);

  const onSubmit = (e) => {
    e.preventDefault();
    if (running) return;
    // start() asks Chrome for access first, inside this event (user gesture); a started scan belongs to the Security tab
    setAsking(granted === false);
    security.start(value)
      .then((started) => { if (started && route.view === 'home') go('security'); })
      .finally(() => setAsking(false));
  };

  const msg = error
    ? <FieldMessage kind="err" id="u-msg">{t(error, { host })}</FieldMessage>
    : asking && host ? <FieldMessage kind="info" id="u-msg">{t('perm.ask', { host })}</FieldMessage> : null;

  const { cur, done } = scanSteps(security.logs);
  const n = done.size + 1;
  const curName = t(`home.s.${cur}`);

  return (
    <section className="home">
      <h1>{t('home.title')}</h1>
      <p className="lead">{t('home.lead')}</p>
      <form className="field" onSubmit={onSubmit} noValidate>
        <label htmlFor="u">{t('home.field')}{fromTab && ` · ${t('home.openTab')}`}</label>
        <div className="frow">
          <input
            id="u" type="text" inputMode="url" autoComplete="url" spellCheck={false} placeholder="www.example.com"
            value={fieldValue} disabled={running}
            aria-invalid={bad || undefined} aria-describedby={msg ? 'u-msg' : undefined}
            onChange={(e) => { edited.current = true; setValue(e.target.value); if (security.error) security.clearError(); }}
          />
          {running
            ? <Button size="lg" icon="stop" onClick={security.stop}>{t('common.stop')}</Button>
            : <Button type="submit" variant="primary" size="lg">{t(error === 'err.timeout' ? 'common.tryAgain' : 'common.scanThisSite')}</Button>}
          {msg}
        </div>
        {running ? (
          <div className="scanbox">
            <div className="pl"><b>{t(`home.now.${cur}`)}</b><span className="t3 num">{t('home.stepOf', { n, total: STEPS.length })}</span></div>
            <Progress value={done.size} max={STEPS.length} label={t('home.progress')}
              valueText={t('home.stepAria', { n, total: STEPS.length, name: curName })} />
            <ol className="steps">
              {STEPS.map((s) => (
                <li key={s} className={done.has(s) ? 'done' : s === cur ? 'cur' : undefined}>
                  {done.has(s) ? <span className="ok"><Icon name="check12" /></span> : <i className="sdot" />}{t(`home.s.${s}`)}
                </li>
              ))}
            </ol>
          </div>
        ) : (
          <p className="hint">
            <Icon name="info" />
            <span>{t('home.hint')}{!asking && granted !== true && ` ${t('home.hintPerm')}`}</span>
          </p>
        )}
      </form>
      <div className={`checks${running ? ' scanning' : ''}`}>
        <h2>{t('home.checks')}</h2>
        <dl>
          {STEPS.map((s) => (
            <div key={s} className={running ? (done.has(s) ? 'done' : 'todo') : undefined}>
              <dt>{running && done.has(s) && <span className="ok"><Icon name="check12" /></span>}{t(`home.q.${s}`)}</dt>
              <dd>{CHECKS[s].map((c) => <code key={c}>{c.startsWith('home.') ? t(c) : c}</code>)}</dd>
            </div>
          ))}
        </dl>
      </div>
      {!running && (
        <div className="alt">
          <span>{t('home.alt')}</span>
          <Button onClick={() => go('links')}>{t('common.findBrokenLinks')}</Button>
        </div>
      )}
    </section>
  );
}
