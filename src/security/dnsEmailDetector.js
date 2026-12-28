// src/security/dnsEmailDetector.js
// Reads the SPF (TXT), MX and DMARC (TXT) records of the scanned domain with the Cloudflare
// DNS-over-HTTPS (DoH) API. Only public DNS records are queried. The query sends the domain to Cloudflare.

import { createFinding } from './findingsModel.js';

// Hosting domains where the site owner does not manage the email DNS
// Short list instead of the Public Suffix List. Move to the PSL if misclassification shows up
const HOSTED_SUFFIXES = [
  'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'herokuapp.com',
  'web.app', 'firebaseapp.com', 'azurewebsites.net', 'blogspot.com', 'wordpress.com', 'wixsite.com',
  'myshopify.com', 'onrender.com', 'fly.dev', 'glitch.me', 'surge.sh', 'ngrok.io', 'ngrok-free.app',
  'replit.app', 'appspot.com', 'cloudfront.net', 'amazonaws.com',
];
const LOCAL_TLDS = ['localhost', 'local', 'test', 'example', 'invalid', 'internal', 'lan', 'home', 'arpa'];
// Two level country domains (example.com.tr, example.co.uk)
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'gen', 'biz', 'info', 'bel', 'web', 'av', 'k12', 'ne', 'or', 'go']);

/**
 * Guesses the organizational domain used for email from the host name (RFC 7489 §3.2).
 * Returns null for hosts outside our scope (local, IP, hosting subdomain).
 */
function getOrganizationalDomain(hostname) {
  const host = (hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host.includes('.') || host.startsWith('[') || host.includes(':')) return null; // single label or IPv6
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return null;
  const labels = host.split('.');
  if (LOCAL_TLDS.includes(labels[labels.length - 1])) return null;
  if (HOSTED_SUFFIXES.some(sfx => host === sfx || host.endsWith(`.${sfx}`))) return null;
  const take = labels.length >= 3 && labels[labels.length - 1].length === 2 && SECOND_LEVEL.has(labels[labels.length - 2]) ? 3 : 2;
  return labels.slice(-take).join('.');
}

const DNS_TYPE_CODE = { TXT: 16, MX: 15 };

/**
 * Queries TXT or MX records with the Cloudflare DoH API.
 * @returns {Promise<string[]|null>} null = query failed (result unknown)
 */
async function queryDoh(domain, type = 'TXT') {
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`;
    const response = await fetch(url, {
      headers: { 'Accept': 'application/dns-json' },
      credentials: 'omit',
      signal: AbortSignal.timeout(4000),
    });
    if (!response.ok) return null;
    const data = await response.json();
    if (data.Status !== 0 && data.Status !== 3) return null; // SERVFAIL etc.: unknown. NXDOMAIN (3): no record
    if (!Array.isArray(data.Answer)) return [];
    // TXT data arrives as quoted chunks: "v=spf1 ..." "~all" → join them. MX: "10 mx.example.com."
    return data.Answer
      .filter(ans => ans.type === DNS_TYPE_CODE[type])
      .map(ans => (ans.data || '').replace(/^"|"$/g, '').replace(/"\s*"/g, '').trim());
  } catch {
    return null;
  }
}

/** Evaluates an SPF record: 'pass-all' | 'weak' | 'ok' */
function evaluateSpf(record) {
  const terms = record.trim().split(/\s+/).slice(1).map(t => t.toLowerCase());
  const all = terms.find(t => /^[+\-~?]?all$/.test(t));
  if (all === 'all' || all === '+all') return 'pass-all';
  if (all === '-all' || all === '~all') return 'ok';
  if (!all && terms.some(t => t.startsWith('redirect='))) return 'ok'; // redirect= continues the record
  return 'weak'; // ?all or no all at all (neutral)
}

/** Returns the p= policy of a DMARC record ('none' if missing). Not confused with sp=. */
function getDmarcPolicy(record) {
  const m = record.match(/(?:^|;)\s*p\s*=\s*(\w+)/i);
  return m ? m[1].toLowerCase() : 'none';
}

/** DMARC pct= value (100 if missing: the policy applies to all mail) */
function getDmarcPct(record) {
  const m = record.match(/(?:^|;)\s*pct\s*=\s*(\d+)/i);
  return m ? Number(m[1]) : 100;
}

/**
 * Checks the SPF and DMARC email security configuration of a domain.
 * @param {string} pageUrl
 * @returns {Promise<Object[]>}
 */
export async function analyzeDnsEmailSecurity(pageUrl) {
  const findings = [];
  let domain;
  try { domain = getOrganizationalDomain(new URL(pageUrl).hostname); } catch { return findings; }
  if (!domain) return findings;

  // ── 1. SPF check ───────────────────────────────────────────────────────────
  const rootTxtRecords = await queryDoh(domain);
  if (rootTxtRecords === null) return findings; // DoH unreachable: avoid false positives

  const spfRecords = rootTxtRecords.filter(txt => /^v=spf1(\s|$)/i.test(txt));
  const spfRecord = spfRecords[0];
  const spfUrl = `dns://${domain}`;

  if (spfRecords.length > 1) {
    // RFC 7208 §4.5: more than one SPF record is a PermError, SPF does not work at all
    findings.push(createFinding({
      category: 'email-security',
      title: 'Multiple SPF Records (SPF Invalid)',
      severity: 'medium',
      confidence: 'high',
      url: spfUrl,
      evidence: `"${domain}" has ${spfRecords.length} SPF records. Receiving mail servers treat this as a permanent error (RFC 7208), so SPF fails for every message: ${spfRecords.map(r => `"${r.substring(0, 150)}"`).join(' / ')}`,
      recommendation: 'Merge the SPF records into a single TXT record that starts with "v=spf1" and ends with "-all" or "~all".',
    }));
  } else if (!spfRecord) {
    findings.push(createFinding({
      category: 'email-security',
      title: 'Missing SPF Record (Email Spoofing Risk)',
      severity: 'medium',
      confidence: 'medium',
      url: spfUrl,
      evidence: `No SPF (Sender Policy Framework) record was found for "${domain}". Receiving mail servers cannot tell which servers may send email for this domain.`,
      recommendation: 'Publish an SPF TXT record listing your mail servers, for example "v=spf1 include:_spf.google.com ~all". If the domain sends no email, publish "v=spf1 -all".',
    }));
  } else {
    const spf = evaluateSpf(spfRecord);
    if (spf === 'pass-all') {
      findings.push(createFinding({
        category: 'email-security',
        title: 'Overly Permissive SPF Record (+all Detected)',
        severity: 'high',
        confidence: 'high',
        url: spfUrl,
        evidence: `The SPF record ends with "+all" (or "all"), which authorizes every server on the internet to send email for "${domain}": "${spfRecord.substring(0, 300)}"`,
        recommendation: 'Replace "+all" with "-all" (hard fail) or "~all" (soft fail) in the SPF record.',
      }));
    } else if (spf === 'weak') {
      findings.push(createFinding({
        category: 'email-security',
        title: 'Weak SPF Record Policy',
        severity: 'low',
        confidence: 'high',
        url: spfUrl,
        evidence: `The SPF record does not end with -all or ~all, so unauthorized senders get a neutral result: "${spfRecord.substring(0, 300)}"`,
        recommendation: 'End the SPF record with "-all" or "~all".',
      }));
    } else {
      findings.push(createFinding({
        kind: 'pass',
        category: 'email-security',
        title: 'Valid SPF Record Configured',
        severity: 'info',
        confidence: 'high',
        url: spfUrl,
        evidence: `SPF record: ${spfRecord.substring(0, 300)}`,
        recommendation: 'Review the SPF record from time to time and remove mail providers you no longer use.',
      }));
    }
  }

  // ── 2. MX check ────────────────────────────────────────────────────────────
  const mxRecords = await queryDoh(domain, 'MX'); // null: unknown, create no finding
  if (mxRecords && mxRecords.length === 0) {
    findings.push(createFinding({
      category: 'email-security',
      title: 'No MX Record (Domain Receives No Email)',
      severity: 'info',
      confidence: 'high',
      url: spfUrl,
      evidence: `No MX record was found for "${domain}", so it cannot receive email. If that is intended, a null MX record (RFC 7505) says so explicitly.`,
      recommendation: 'If the domain should receive email, add the MX records of your mail provider. If it never receives email, publish a null MX record ("0 .").',
    }));
  } else if (mxRecords && mxRecords.length === 1 && /^0\s+\.$/.test(mxRecords[0])) {
    // RFC 7505 null MX: the domain accepts no mail
    const blocksAll = spfRecords.length === 1 && /^v=spf1\s+-all$/i.test(spfRecord.trim());
    findings.push(createFinding({
      kind: 'pass',
      category: 'email-security',
      title: 'Null MX Record Published (Domain Accepts No Email)',
      severity: 'info',
      confidence: 'high',
      url: spfUrl,
      evidence: blocksAll
        ? `"${domain}" publishes a null MX record (RFC 7505) and "v=spf1 -all", so it neither receives nor sends email.`
        : `"${domain}" publishes a null MX record (RFC 7505), so it accepts no email.`,
      recommendation: blocksAll
        ? 'Keep both records as they are.'
        : 'If the domain also sends no email, set its SPF record to "v=spf1 -all".',
    }));
  }

  // ── 3. DMARC check ─────────────────────────────────────────────────────────
  const dmarcDomain = `_dmarc.${domain}`;
  const dmarcTxtRecords = await queryDoh(dmarcDomain);
  if (dmarcTxtRecords === null) return findings;

  const dmarcRecord = dmarcTxtRecords.find(txt => txt.toLowerCase().startsWith('v=dmarc1'));
  const dmarcUrl = `dns://${dmarcDomain}`;

  if (!dmarcRecord) {
    findings.push(createFinding({
      category: 'email-security',
      title: 'Missing DMARC Policy (Phishing & Impersonation Risk)',
      severity: 'medium',
      confidence: 'high',
      url: dmarcUrl,
      evidence: `No DMARC record was found at "${dmarcDomain}". Receiving mail servers get no instruction for emails that fail SPF/DKIM checks for this domain.`,
      recommendation: `Publish a DMARC TXT record at "${dmarcDomain}", for example "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@${domain}". Start with p=none to collect reports if needed, then move to quarantine or reject.`,
    }));
  } else if (getDmarcPolicy(dmarcRecord) === 'none') {
    findings.push(createFinding({
      category: 'email-security',
      title: 'DMARC Policy Set to Monitoring Only (p=none)',
      severity: 'low',
      confidence: 'high',
      url: dmarcUrl,
      evidence: `The DMARC policy is "p=none", so emails that fail checks are still delivered; only reports are collected: "${dmarcRecord.substring(0, 300)}"`,
      recommendation: 'After reviewing the DMARC aggregate reports (rua), change the policy to "p=quarantine" or "p=reject".',
    }));
  } else if (getDmarcPct(dmarcRecord) < 100) {
    const pct = getDmarcPct(dmarcRecord);
    findings.push(createFinding({
      category: 'email-security',
      title: 'DMARC Policy Applied to Only Part of the Mail (pct below 100)',
      severity: 'low',
      confidence: 'high',
      url: dmarcUrl,
      evidence: `The DMARC policy is "p=${getDmarcPolicy(dmarcRecord)}" but "pct=${pct}" applies it to only ${pct}% of the mail that fails the checks; the rest is delivered: "${dmarcRecord.substring(0, 300)}"`,
      recommendation: 'Remove the pct tag or set it to "pct=100" so the policy applies to all mail that fails the checks.',
    }));
  } else {
    findings.push(createFinding({
      kind: 'pass',
      category: 'email-security',
      title: 'Enforcing DMARC Policy Active',
      severity: 'info',
      confidence: 'high',
      url: dmarcUrl,
      evidence: `DMARC record: ${dmarcRecord.substring(0, 300)}`,
      recommendation: 'Keep monitoring the DMARC aggregate reports.',
    }));
  }

  return findings;
}
