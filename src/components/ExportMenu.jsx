// Export button + menu for the report headers (Security: kind="security", Links: kind="links"):
// Copy all fixes (<platform>), Client report (go('report')), JSON, CSV.
import { Button, CopyButton, Icon, Popover, hidePopover } from './ui';
import { useApp, areaOf, hostOf, appVersion, useFixPlatform } from '../state';
import { useT } from '../utils/i18n.js';
import { allFixes } from '../security/fixSnippetsEngine.js';
import { sanitizeFindingForExport } from '../security/findingsModel.js';
import { translateEvidence, translateRecommendation } from '../utils/findingTranslator.js';
import { downloadFile, toCsv } from '../report/download.js';
import { PLATFORM_LABEL } from '../report/model.js';

const stamp = () => new Date().toISOString().slice(0, 10);

function securityRows(findings, t) {
  const head = ['severity', 'area', 'issue', 'rule', 'confidence', 'url', 'header', 'cookie', 'parameter', 'evidence', 'fix']
    .map((k) => t('export.col.' + k));
  return [head, ...findings.map((f) => [
    t('sev.' + f.severity), t('area.' + areaOf(f)), f.copy?.title || '', f.title, f.confidence || '', f.url || '',
    f.header || '', f.cookieName || '', f.parameter || '',
    translateEvidence(f.evidence || '', t.lang, f) || '', translateRecommendation(f.recommendation || '', t.lang) || '',
  ])];
}

function linkRows(results, t) {
  const head = ['url', 'status', 'final', 'type', 'foundOn', 'text', 'redirect', 'time', 'error'].map((k) => t('export.col.' + k));
  return [head, ...results.map((r) => [
    r.url, r.statusCode, r.finalStatus ?? '', t(r.kind === 'external' ? 'export.external' : 'export.internal'),
    r.sources?.map((s) => s.page).join(' ') || r.foundOn || r.referer || '', r.sources?.map((s) => s.text).filter(Boolean).join(' | ') || '',
    r.redirectDestination || '', r.responseTime ?? '', r.error || '',
  ])];
}

function Items({ kind, t, app }) {
  const { security, links, go } = app;
  const close = () => hidePopover(`export-${kind}`);
  const meta = kind === 'links' ? links.meta : security.meta;
  const host = meta?.host || hostOf(kind === 'links' ? links.results[0]?.url : security.findings[0]?.url) || 'site';
  const name = (ext) => `web-scanner-${kind}-${host}-${stamp()}.${ext}`;
  // the platform last picked in a finding, unless that was a DNS record or page-code fix
  const [picked] = useFixPlatform();
  const platform = picked && !['dns', 'html'].includes(picked) ? picked : security.platform.platform;
  const fixes = security.hasReport ? allFixes(security.findings, platform) : null;

  const json = () => {
    const base = { tool: 'Web Scanner', version: appVersion(), type: kind, url: meta?.url || '', scannedAt: meta?.finishedAt || meta?.startedAt || '' };
    const data = kind === 'links'
      ? { ...base, stats: links.stats, results: links.results }
      : { ...base, summary: security.summary, platform, findings: security.findings.map(({ copy, ...f }) => ({ ...sanitizeFindingForExport(f), plainTitle: copy?.title || '', why: copy?.why || '' })) };
    downloadFile(name('json'), JSON.stringify(data, null, 2), 'application/json');
    close();
  };
  const csv = () => {
    const rows = kind === 'links' ? linkRows(links.results, t) : securityRows(security.findings, t);
    downloadFile(name('csv'), toCsv(rows), 'text/csv;charset=utf-8');
    close();
  };
  const hasData = kind === 'links' ? links.results.length > 0 : security.hasReport;

  return (
    <>
      {fixes && (
        <CopyButton base="mi" text={() => fixes.text} disabled={!fixes.count}
          label={t('export.copyFixes', { platform: PLATFORM_LABEL[platform] || platform })} />
      )}
      {security.hasReport && (
        <button type="button" className="mi" onClick={() => { close(); go('report', kind === 'links' ? 'links' : null); }}>
          {t('report.title')}<span className="r">{t('export.printable')}</span>
        </button>
      )}
      {(fixes || security.hasReport) && <div className="msep" />}
      <button type="button" className="mi" onClick={json} disabled={!hasData}>JSON</button>
      <button type="button" className="mi" onClick={csv} disabled={!hasData}>CSV</button>
    </>
  );
}

export default function ExportMenu({ kind }) {
  const t = useT();
  const app = useApp();
  const id = `export-${kind}`;
  return (
    <>
      <Button popovertarget={id}>{t('common.export')}<Icon name="down" /></Button>
      <Popover id={id}>
        <Items kind={kind} t={t} app={app} />
      </Popover>
    </>
  );
}
