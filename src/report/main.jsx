// report.html: the client report paper in a tab, for printing. ReportScreen saves the model
// (chrome.storage.local.web_scanner_report) before opening this page.
import React, { useEffect, useState } from 'react';
import ReactDOM from 'react-dom/client';
import Paper from './Paper.jsx';
import { REPORT_KEY } from './model.js';
import { Button } from '../components/ui';
import { applyTheme } from '../state/app.js';
import { LangContext, getInitialLang, makeT } from '../utils/i18n.js';
import '../styles/tokens.css';
import '../styles/app.css';
import '../styles/screens/history.css';

try { applyTheme(localStorage.getItem('web_scanner_theme')); } catch {}

function ReportPage() {
  const [state, setState] = useState(null); // null = loading, { model } | { model: null }
  const uiLang = getInitialLang();
  const t = makeT(uiLang);
  useEffect(() => {
    (async () => {
      let model = null;
      try {
        model = (await chrome.storage.local.get(REPORT_KEY))[REPORT_KEY] || null;
      } catch {}
      setState({ model });
    })();
  }, []);
  useEffect(() => {
    document.documentElement.lang = state?.model?.lang || uiLang;
    if (state?.model) document.title = `${makeT(state.model.lang)('report.heading')}: ${state.model.host}`;
  }, [state, uiLang]);
  if (!state) return null;
  if (!state.model) return <main className="rp-main"><p className="t2">{t('report.noData')}</p></main>;
  return (
    <LangContext.Provider value={state.model.lang}>
      <div className="rp-bar noprint">
        <Button variant="primary" size="lg" icon="print" onClick={() => window.print()}>{t('report.print')}</Button>
      </div>
      <main className="rp-main"><Paper model={state.model} label={t('report.preview')} /></main>
    </LangContext.Provider>
  );
}

ReactDOM.createRoot(document.getElementById('root')).render(<React.StrictMode><ReportPage /></React.StrictMode>);
