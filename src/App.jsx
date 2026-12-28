// App shell: 48px header (logo, Security/Links tabs, History, Menu), hash routing to the screens
// and the Scan settings sheet. Screens read state via useApp().
import { useRef } from 'react';
import { Icon, IconButton, Popover, Segmented, hidePopover, showPopover } from './components/ui';
import SettingsSheet from './components/SettingsSheet.jsx';
import SecurityScreen, { SiteScreen } from './screens/SecurityScreen.jsx';
import LinksScreen from './screens/LinksScreen.jsx';
import NetworkScreen from './screens/NetworkScreen.jsx';
import HistoryScreen from './screens/HistoryScreen.jsx';
import DiffScreen from './screens/DiffScreen.jsx';
import ReportScreen from './screens/ReportScreen.jsx';
import SendScreen from './screens/SendScreen.jsx';
import HomeScreen from './screens/HomeScreen.jsx';
import { siteFindings } from './screens/security/model.js';
import {
  AppContext, SURFACE, useRoute, useWide, usePrefs, useScanOptions,
  useSecurityScan, useLinkScan, useNetwork, useActiveTab, isBroken, isIssue, appVersion, extUrl, openTab,
} from './state';
import { LangContext, getInitialLang, makeT } from './utils/i18n.js';

const SECURITY_VIEWS = ['home', 'security', 'site', 'report', 'send', 'network'];
const NO_COUNT_VIEWS = ['home', 'history', 'diff'];

function Header({ app }) {
  const { t, route, go, security, links } = app;
  const tabs = useRef([]);
  const showCount = !NO_COUNT_VIEWS.includes(route.view);
  // Whole site: the site's issue count once the crawl checked its pages
  const site = route.view === 'site' ? siteFindings(links, security, security.meta?.host || links.meta?.host) : null;
  const secN = site ? site.filter(isIssue).length : security.hasReport ? security.summary.issues : null;
  const lnkN = links.results.length ? links.results.filter(isBroken).length : null;
  const items = [
    { id: 'security', label: t('nav.security'), n: secN, aria: 'nav.securityN', on: SECURITY_VIEWS.includes(route.view) },
    { id: 'links', label: t('nav.links'), n: lnkN, aria: 'nav.linksN', on: route.view === 'links' },
  ];
  // arrow keys move between the two tabs (WAI-ARIA tabs pattern)
  const onKey = (e, i) => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    const j = (i + (e.key === 'ArrowRight' ? 1 : -1) + items.length) % items.length;
    tabs.current[j]?.focus();
    go(items[j].id);
  };
  return (
    <header className="hdr">
      <div className="wrap">
        <a className="logo" href="#home" aria-label={t('app.name')}><Icon name="logo" /><span>{t('app.name')}</span></a>
        <div className="tabs" role="tablist" aria-label={t('nav.sections')}>
          {items.map((it, i) => (
            <button
              key={it.id} ref={(el) => { tabs.current[i] = el; }} type="button" className="tab" role="tab"
              aria-selected={it.on} tabIndex={it.on || (!items.some((x) => x.on) && i === 0) ? 0 : -1}
              onClick={() => go(it.id)} onKeyDown={(e) => onKey(e, i)}
              aria-label={showCount && it.n != null ? t(it.aria, { n: it.n }) : undefined}
            >
              {it.label}{showCount && it.n != null && <span className="n num">{it.n}</span>}
            </button>
          ))}
        </div>
        <div className="grow" />
        <IconButton
          icon="clock" label={t('nav.history')} onClick={() => go('history')}
          aria-current={route.view === 'history' || route.view === 'diff' ? 'page' : undefined}
        />
        <IconButton icon="menu" label={t('nav.menu')} popovertarget="menu" />
      </div>
    </header>
  );
}

function Menu({ app }) {
  const { t, lang, setLang, theme, setTheme, go, route, surface } = app;
  const close = () => hidePopover('menu');
  const openInTab = () => {
    close();
    openTab(extUrl(`index.html?view=tab#${route.view}${route.arg != null ? '/' + encodeURIComponent(route.arg) : ''}`));
  };
  return (
    <Popover id="menu">
      <Segmented kind="mseg" label={t('menu.language')} value={lang} onChange={setLang}
        items={[{ id: 'en', label: 'EN' }, { id: 'tr', label: 'TR' }]} />
      <Segmented kind="mseg" label={t('menu.theme')} value={theme} onChange={setTheme}
        items={[{ id: 'system', label: t('menu.themeSystem') }, { id: 'dark', label: t('menu.themeDark') }, { id: 'light', label: t('menu.themeLight') }]} />
      <div className="msep" />
      <button type="button" className="mi" onClick={() => { close(); go('home'); }}>{t('menu.scanAnother')}</button>
      <button type="button" className="mi" onClick={() => { close(); showPopover('settings'); }}>{t('menu.scanSettings')}</button>
      <button type="button" className="mi" onClick={() => { close(); go('network'); }}>{t('menu.network')}</button>
      {surface !== 'tab' && <button type="button" className="mi" onClick={openInTab}>{t('menu.openInTab')}</button>}
      <div className="mi wide-only">
        {t('menu.shortcuts')}
        <span className="r"><span><kbd>j</kbd>/<kbd>k</kbd> {t('menu.shortcutsNav')} · <kbd>c</kbd> {t('menu.shortcutsCopy')}</span></span>
      </div>
      <div className="msep" />
      <div className="mi">{t('menu.about')}<span className="r">v{appVersion()}</span></div>
    </Popover>
  );
}

function Screen({ app }) {
  const { route, security } = app;
  switch (route.view) {
    case 'home': return <HomeScreen />;
    case 'site': return <SiteScreen />;
    case 'links': return <LinksScreen />;
    case 'network': return <NetworkScreen />;
    case 'history': return <HistoryScreen />;
    case 'diff': return <DiffScreen scanId={route.arg} />;
    case 'report': return <ReportScreen />;
    case 'send': return <SendScreen />;
    // Security tab: the target bar (Home) until a report exists and while a scan runs, then the report
    default: return security.hasReport ? <SecurityScreen /> : <HomeScreen />;
  }
}

export default function App() {
  const prefs = usePrefs(getInitialLang());
  const t = makeT(prefs.lang);
  const route = useRoute();
  const wide = useWide();
  const security = useSecurityScan(prefs.lang);
  const links = useLinkScan(prefs.lang);
  const network = useNetwork();
  const tab = useActiveTab();
  const [scanOptions, setScanOptions] = useScanOptions();
  const app = {
    t, ...prefs, surface: SURFACE, wide, route, go: route.go,
    security, links, network, tab, scanOptions, setScanOptions,
  };

  return (
    <LangContext.Provider value={prefs.lang}>
      <AppContext.Provider value={app}>
        <Header app={app} />
        <main className="wrap"><Screen app={app} /></main>
        <Menu app={app} />
        <SettingsSheet />
      </AppContext.Provider>
    </LangContext.Provider>
  );
}
