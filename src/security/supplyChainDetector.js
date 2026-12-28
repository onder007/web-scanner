// src/security/supplyChainDetector.js
// Maps third party script, iframe and tracker resources included in the page
// (Google Tag Manager, Facebook Pixel, Yandex Metrika, Hotjar etc.) and assesses the risk.

import { createFinding } from './findingsModel.js';

// Known third party tracker and marketing providers
const KNOWN_TRACKERS = [
  { name: 'Google Tag Manager', domain: 'googletagmanager.com', risk: 'Can inject arbitrary external JS into the page DOM without code review.' },
  { name: 'Facebook / Meta Pixel', domain: 'connect.facebook.net', risk: 'Exfiltrates page metadata and tracking IDs to third-party endpoints.' },
  { name: 'Hotjar Session Recorder', domain: 'static.hotjar.com', risk: 'May record and transmit sensitive user keystrokes/form inputs if masking is not strictly configured.' },
  { name: 'Yandex Metrika', domain: 'mc.yandex.ru', risk: 'Full-session replay recording and cross-border analytics transmission.' },
  { name: 'TikTok Pixel', domain: 'analytics.tiktok.com', risk: 'Third-party behavioral ad tracking.' }
];

/**
 * Analyzes external scripts and resources to build the supply chain map.
 * @param {string[]} scriptSrcs - External script URLs loaded on the page
 * @param {string} pageUrl - Target URL
 * @returns {Object[]} findings
 */
export function analyzeSupplyChainTrackers(scriptSrcs, pageUrl) {
  const findings = [];
  if (!scriptSrcs || scriptSrcs.length === 0) return findings;

  let pageOrigin = '';
  try { pageOrigin = new URL(pageUrl).origin; } catch { return findings; }

  const thirdPartyDomains = new Set();
  const matchedTrackers = [];

  for (const src of scriptSrcs) {
    try {
      const u = new URL(src);
      if (u.origin !== pageOrigin) {
        thirdPartyDomains.add(u.hostname);

        for (const tracker of KNOWN_TRACKERS) {
          if (u.hostname.includes(tracker.domain)) {
            matchedTrackers.push(tracker);
          }
        }
      }
    } catch {}
  }

  // Session replay warning (Hotjar, Yandex Webvisor etc.)
  const sessionRecorders = matchedTrackers.filter(t => t.name.includes('Hotjar') || t.name.includes('Yandex'));
  if (sessionRecorders.length > 0) {
    findings.push(createFinding({
      category: 'configuration',
      title: 'Session Replay / Keystroke Tracker Script Active',
      severity: 'low',
      confidence: 'high',
      url: pageUrl,
      evidence: `Active session recorders detected:\n${sessionRecorders.map(s => `  • ${s.name}: ${s.risk}`).join('\n')}`,
      recommendation: 'Ensure strict input field masking (e.g. `data-hj-suppress`) is applied to all sensitive form fields (passwords, credit cards, PII) so keystrokes are not sent to third-party recording servers.'
    }));
  }

  // Supply chain summary
  if (thirdPartyDomains.size > 0) {
    findings.push(createFinding({
      category: 'configuration',
      title: `Third-Party Script Supply Chain Map (${thirdPartyDomains.size} External Hosts)`,
      severity: 'info',
      confidence: 'high',
      url: pageUrl,
      evidence: `The page relies on ${thirdPartyDomains.size} external hosts to execute JavaScript in the user's browser context:\n${Array.from(thirdPartyDomains).slice(0, 10).map(d => `  • ${d}`).join('\n')}`,
      recommendation: 'Periodically review third-party scripts. Every external script possesses full DOM access and could potentially compromise site integrity if the vendor is compromised.'
    }));
  }

  return findings;
}
