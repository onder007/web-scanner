// Client report editor + paper preview (view 'report'). Printing from the popup opens
// report.html in a tab (the model is saved to chrome.storage.local first); side panel and tab print this page.
import { useEffect, useMemo, useRef, useState } from 'react';
import { Button, FieldMessage, Icon, Segmented } from '../components/ui';
import { useApp, isBroken, localGet, localSet, extUrl, openTab, hasChrome, hostOf } from '../state';
import { makeT, useT } from '../utils/i18n.js';
import Paper from '../report/Paper.jsx';
import { buildReport, PLATFORM_LABEL, REPORT_KEY } from '../report/model.js';
import '../styles/screens/history.css';

const PREFS_KEY = 'web_scanner_report_prefs'; // agency, logo (data URL), include: kept for the next report
const LOGO_TYPES = ['image/png', 'image/svg+xml'];
const LOGO_MAX = 500 * 1024;
const DEFAULT_INC = { fix: true, ev: false, links: true };

export default function ReportScreen() {
  const t = useT();
  const { security, links, surface, route } = useApp();
  const [agency, setAgency] = useState('');
  const [logo, setLogo] = useState('');
  const [inc, setInc] = useState(DEFAULT_INC);
  const [client, setClient] = useState('');
  const [rlang, setRlang] = useState(t.lang);
  const [logoErr, setLogoErr] = useState('');
  const loaded = useRef(false);
  const fileRef = useRef(null);

  useEffect(() => {
    localGet(PREFS_KEY).then((p) => {
      if (p) { setAgency(p.agency || ''); setLogo(p.logo || ''); setInc({ ...DEFAULT_INC, ...p.include }); }
      loaded.current = true;
    });
  }, []);
  useEffect(() => { if (loaded.current) localSet(PREFS_KEY, { agency, logo, include: inc }); }, [agency, logo, inc]);

  const host = security.meta?.host || hostOf(security.findings[0]?.url || '');
  const linkData = useMemo(() => (links.results.length && links.meta?.host === host
    ? { rows: links.results.filter(isBroken), stats: links.stats } : null), [links.results, links.stats, links.meta, host]);
  const platform = security.platform.platform;
  const model = useMemo(() => (security.hasReport ? buildReport({
    findings: security.findings, summary: security.summary, platform, host,
    date: security.meta?.finishedAt || security.meta?.startedAt || new Date().toISOString(),
    links: linkData, opts: { agency, logo, client, include: { ...inc, links: inc.links && !!linkData } },
  }, rlang, makeT(rlang)) : null), [security.hasReport, security.findings, security.summary, security.meta, platform, host, linkData, agency, logo, client, inc, rlang]);

  const backTo = route.arg === 'links' ? 'links' : 'security';
  const back = <a className="back" href={'#' + backTo}><Icon name="left" />{t('common.backToReport')}</a>;
  if (!model) {
    return (
      <section className="page wide">{back}<h1>{t('report.title')}</h1>
        <div className="empty"><p>{t('report.noReport')}</p></div>
      </section>
    );
  }

  const onLogo = (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (!LOGO_TYPES.includes(file.type)) { setLogoErr('report.logoBad'); return; }
    if (file.size > LOGO_MAX) { setLogoErr('report.logoTooBig'); return; }
    const r = new FileReader();
    r.onload = () => { setLogoErr(''); setLogo(String(r.result)); };
    r.readAsDataURL(file);
  };

  // the 800x600 popup closes under the print dialog: it prints from report.html in a tab; side panel and tab print here
  const inPopup = surface === 'popup';
  const print = async () => {
    if (!inPopup) { window.print(); return; }
    if (hasChrome) await chrome.storage.local.set({ [REPORT_KEY]: model });
    openTab(extUrl('report.html'));
  };

  const check = (k, label, disabled) => (
    <label className="cb">
      <input type="checkbox" checked={!disabled && inc[k]} disabled={disabled} onChange={(e) => setInc((p) => ({ ...p, [k]: e.target.checked }))} />
      {label}
    </label>
  );

  return (
    <section className="page wide">
      {back}
      <div className="ph noprint">
        <h1>{t('report.title')}</h1>
        <Button variant="primary" size="lg" icon={inPopup ? 'out' : 'print'} onClick={print}>{t(inPopup ? 'report.openTab' : 'report.print')}</Button>
      </div>
      <p className="lead">{t('report.lead')}</p>
      <div className="rgrid">
        <form className="form" onSubmit={(e) => e.preventDefault()}>
          <div>
            <label className="flabel" htmlFor="rp-agency">{t('report.agency')}</label>
            <input type="text" id="rp-agency" value={agency} maxLength={80} onChange={(e) => setAgency(e.target.value)} />
          </div>
          <div>
            <span className="flabel">{t('report.logo')}</span>
            <div className="toolbar">
              <Button onClick={() => fileRef.current?.click()} aria-describedby="rp-logo-help">{t('report.chooseLogo')}</Button>
              <input ref={fileRef} type="file" accept="image/png,image/svg+xml" hidden onChange={onLogo} />
              {logo
                ? <Button variant="ghost" onClick={() => setLogo('')}>{t('report.removeLogo')}</Button>
                : <span className="t3 sm">{t('report.logoTypes')}</span>}
            </div>
            <p className="help" id="rp-logo-help">{t(logo ? 'report.hasLogo' : 'report.noLogo')}</p>
            {logoErr && <FieldMessage kind="err">{t(logoErr)}</FieldMessage>}
          </div>
          <div>
            <label className="flabel" htmlFor="rp-client">{t('report.client')}</label>
            <input type="text" id="rp-client" value={client} maxLength={80} onChange={(e) => setClient(e.target.value)} />
          </div>
          <div>
            <span className="flabel" id="rp-lang">{t('report.lang')}</span>
            <Segmented kind="segc" label={t('report.lang')} value={rlang} onChange={setRlang}
              items={[{ id: 'en', label: 'English' }, { id: 'tr', label: 'Türkçe' }]} />
          </div>
          <fieldset>
            <legend>{t('report.include')}</legend>
            {check('fix', t('report.incFix', { platform: PLATFORM_LABEL[platform] || platform }))}
            {check('ev', t('report.incEv'))}
            {check('links', t('report.incLinks'), !linkData)}
          </fieldset>
          <p className="help rp-help">{t('report.help')}</p>
        </form>
        <div className="paperbox"><Paper model={model} label={t('report.preview')} inApp /></div>
      </div>
    </section>
  );
}
