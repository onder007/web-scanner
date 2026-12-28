// Options page (options.html, "More settings" in the Scan settings sheet): link scan timeout and skipped paths
// (chrome.storage.local web_scanner_link_options_v2, same record as the sheet) and the security check toggles
// (chrome.storage.sync securitySettings, read by src/background.js). Same tokens, theme and language as the app.
import { useEffect, useState } from 'react';
import { Button, Icon, FieldMessage } from '../components/ui';
import { DEFAULT_SCAN_OPTIONS, applyTheme, localGet, localSet, hasChrome } from '../state';
import { LangContext, getInitialLang, makeT } from '../utils/i18n.js';

const OPTIONS_KEY = 'web_scanner_link_options_v2';
const TIMEOUT = [1000, 25000];
const DEFAULTS = {
  enableDomXss: true,
  enableSecrets: true,
  enableWaf: true,
  enableTechStack: true,
  enableErrorTrace: true,
};
const CHECKS = [
  ['enableSecrets', 'optSecrets'],
  ['enableWaf', 'optWaf'],
  ['enableTechStack', 'optTech'],
  ['enableErrorTrace', 'optErrorTrace'],
  ['enableDomXss', 'optDomXss'],
];

const readTheme = () => { try { return localStorage.getItem('web_scanner_theme'); } catch { return null; } };

export default function Options() {
  const lang = getInitialLang();
  const t = makeT(lang);
  const [checks, setChecks] = useState(DEFAULTS);
  const [timeout, setTimeoutMs] = useState(String(DEFAULT_SCAN_OPTIONS.timeout));
  const [exclude, setExclude] = useState('');
  const [saved, setSaved] = useState(false);
  const [touched, setTouched] = useState(false);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = `${t('optTitle')} · ${t('app.name')}`;
    applyTheme(readTheme());
    const onTheme = (e) => { if (e.key === 'web_scanner_theme') applyTheme(e.newValue); };
    addEventListener('storage', onTheme);
    if (hasChrome) {
      chrome.storage.sync.get(['securitySettings'], (r) => {
        const stored = r.securitySettings || {};
        // keep only the known toggles (drops the removed autoScanEnabled flag on the next save)
        setChecks(Object.fromEntries(Object.keys(DEFAULTS).map((k) => [k, stored[k] ?? DEFAULTS[k]])));
      });
    }
    localGet(OPTIONS_KEY).then((o) => {
      if (!o) return;
      if (o.timeout) setTimeoutMs(String(o.timeout));
      setExclude((o.excludeFolders || []).join(', '));
    });
    return () => removeEventListener('storage', onTheme);
  }, [lang]); // eslint-disable-line react-hooks/exhaustive-deps

  const badTimeout = !/^\d+$/.test(timeout.trim()) || +timeout < TIMEOUT[0] || +timeout > TIMEOUT[1];
  const dirty = () => setSaved(false);

  const save = async (e) => {
    e.preventDefault();
    setTouched(true);
    if (badTimeout) return;
    const current = (await localGet(OPTIONS_KEY)) || {};
    localSet(OPTIONS_KEY, {
      ...DEFAULT_SCAN_OPTIONS, ...current,
      timeout: +timeout,
      excludeFolders: exclude.split(',').map((s) => s.trim()).filter(Boolean),
    });
    if (hasChrome) chrome.storage.sync.set({ securitySettings: checks });
    setSaved(true);
  };

  return (
    <LangContext.Provider value={lang}>
      <header className="hdr">
        <div className="wrap"><span className="logo"><Icon name="logo" /><span>{t('app.name')}</span></span></div>
      </header>
      <main className="wrap">
        <form className="home opt" onSubmit={save} noValidate>
          <h1>{t('optTitle')}</h1>
          <p className="lead">{t('optSubtitle')}</p>

          <section className="opt-s" aria-labelledby="opt-links">
            <h2 id="opt-links">{t('optLinks')}</h2>
            <div className="sf">
              <div className="sline">
                <label className="flabel" htmlFor="opt-timeout">{t('optTimeout')}</label>
                <input
                  type="number" id="opt-timeout" min={TIMEOUT[0]} max={TIMEOUT[1]} step={500} value={timeout}
                  aria-invalid={touched && badTimeout ? true : undefined} aria-describedby="opt-timeout-msg"
                  onChange={(e) => { setTimeoutMs(e.target.value); dirty(); }}
                />
              </div>
              {touched && badTimeout
                ? <FieldMessage kind="err" id="opt-timeout-msg">{t('set.range', { min: t.num(TIMEOUT[0]), max: t.num(TIMEOUT[1]) })}</FieldMessage>
                : <p className="help" id="opt-timeout-msg">{t('optTimeoutDesc')}</p>}
            </div>
            <div className="sf">
              <label className="flabel" htmlFor="opt-exclude">{t('optExclude')}</label>
              <input
                type="text" id="opt-exclude" spellCheck={false} placeholder="/wp-admin, /cdn-cgi" value={exclude}
                aria-describedby="opt-exclude-help" onChange={(e) => { setExclude(e.target.value); dirty(); }}
              />
              <p className="help" id="opt-exclude-help">{t('optExcludeDesc')}</p>
            </div>
          </section>

          <section className="opt-s" aria-labelledby="opt-checks">
            <h2 id="opt-checks">{t('optChecks')}</h2>
            {CHECKS.map(([name, key]) => (
              <div className="sf" key={name}>
                <div className="sline">
                  <label className="flabel" htmlFor={`opt-${name}`}>{t(key)}</label>
                  <input
                    type="checkbox" className="sw" id={`opt-${name}`} checked={!!checks[name]} aria-describedby={`opt-${name}-d`}
                    onChange={(e) => { setChecks((c) => ({ ...c, [name]: e.target.checked })); dirty(); }}
                  />
                </div>
                <p className="help" id={`opt-${name}-d`}>{t(`${key}Desc`)}</p>
              </div>
            ))}
          </section>

          <div className="opt-act">
            <Button type="submit" variant="primary" size="lg">{t('optSave')}</Button>
            <span className="opt-saved" role="status">{saved && <><span className="ok"><Icon name="check12" /></span>{t('optSaved')}</>}</span>
          </div>
        </form>
      </main>
    </LangContext.Provider>
  );
}
