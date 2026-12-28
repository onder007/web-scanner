// test/securityChecks.test.js
// Email DNS and frame-ancestors checks. Run: npm test
// DoH responses come from a fake fetch, nothing goes to the network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeDnsEmailSecurity } from '../src/security/dnsEmailDetector.js';
import { getHeaderSummary } from '../src/security/headerDetector.js';
import { getFindingCopy } from '../src/utils/findingCopy.js';
import { translateEvidence, translateRecommendation, translateTitle } from '../src/utils/findingTranslator.js';
import { isPrivateHost } from '../src/scan/links.js';
import { analyzeCookies, getCookieSummary } from '../src/security/cookieDetector.js';
import { detectVulnerableLibraries } from '../src/security/jsLibraryDetector.js';
import { detectWaf } from '../src/security/wafDetector.js';
import { checkHttpToHttpsRedirect, checkSecurityTxt } from '../src/security/robotsTxtAnalyzer.js';
import { isPrivateTarget } from '../src/scan/links.js';
import { discoverSitemapUrls } from '../src/scan/sitemap.js';
import { detectBrokenLinkHijacking } from '../src/security/sensitiveResourceDetector.js';
import { extractLinks } from '../src/scan/links.js';
import { parseForms } from '../src/scan/siteSecurity.js';
import { calculateCompliance } from '../src/security/complianceEngine.js';
import { createFinding } from '../src/security/findingsModel.js';
import { detectDnsPrefetchLeakage, detectHeaderDisclosure } from '../src/security/infoDisclosureDetector.js';
import { analyzeClientStorage } from '../src/security/clientStorageDetector.js';

// zone: { 'example.com/TXT': ['v=spf1 -all'], 'example.com/MX': ['10 mx.example.com.'], ... }
// Missing key = no record (NXDOMAIN), null = DoH error
function stubDoh(zone) {
  globalThis.fetch = async (url) => {
    const u = new URL(url);
    const key = `${u.searchParams.get('name')}/${u.searchParams.get('type')}`;
    if (zone[key] === null) return { ok: false, json: async () => ({}) };
    const type = u.searchParams.get('type') === 'MX' ? 15 : 16;
    const Answer = (zone[key] || []).map((data) => ({ type, data: type === 16 ? `"${data}"` : data }));
    return { ok: true, json: async () => ({ Status: Answer.length ? 0 : 3, Answer }) };
  };
}

const scan = async (zone) => {
  stubDoh(zone);
  return analyzeDnsEmailSecurity('https://www.example.com/');
};
const titles = (findings) => findings.map((f) => f.title);
const base = {
  'example.com/TXT': ['v=spf1 -all'],
  'example.com/MX': ['10 mx.example.com.'],
  '_dmarc.example.com/TXT': ['v=DMARC1; p=reject'],
};

test('two SPF records make SPF invalid', async () => {
  const f = await scan({ ...base, 'example.com/TXT': ['v=spf1 -all', 'v=spf1 include:_spf.google.com ~all'] });
  assert.ok(titles(f).includes('Multiple SPF Records (SPF Invalid)'));
  assert.ok(!titles(f).includes('Valid SPF Record Configured'));
  assert.equal(f.find((x) => x.title.startsWith('Multiple SPF')).kind, 'issue');
});

test('one SPF record is still judged on its own', async () => {
  const f = await scan(base);
  assert.ok(titles(f).includes('Valid SPF Record Configured'));
  assert.ok(!titles(f).some((t) => t.startsWith('Multiple SPF')));
});

test('DMARC pct below 100 is not full enforcement', async () => {
  const f = await scan({ ...base, '_dmarc.example.com/TXT': ['v=DMARC1; p=reject; pct=10'] });
  const pct = f.find((x) => /pct/.test(x.title));
  assert.ok(pct, titles(f).join(' | '));
  assert.equal(pct.kind, 'issue');
  assert.match(pct.evidence, /pct=10/);
  assert.ok(!titles(f).includes('Enforcing DMARC Policy Active'));
});

test('DMARC pct=100 or no pct is full enforcement', async () => {
  for (const rec of ['v=DMARC1; p=quarantine; pct=100', 'v=DMARC1; p=reject; rua=mailto:a@example.com']) {
    const f = await scan({ ...base, '_dmarc.example.com/TXT': [rec] });
    assert.ok(titles(f).includes('Enforcing DMARC Policy Active'), rec);
  }
});

test('null MX (RFC 7505) is a pass, no MX is a note', async () => {
  const nullMx = await scan({ ...base, 'example.com/MX': ['0 .'] });
  const pass = nullMx.find((x) => x.title.startsWith('Null MX'));
  assert.ok(pass, titles(nullMx).join(' | '));
  assert.equal(pass.kind, 'pass');

  const noMx = await scan({ ...base, 'example.com/MX': [] });
  const note = noMx.find((x) => x.title.startsWith('No MX'));
  assert.ok(note, titles(noMx).join(' | '));
  assert.equal(note.kind, 'note');

  const normal = await scan(base);
  assert.ok(!titles(normal).some((t) => /MX/.test(t)));
});

test('an MX lookup failure produces no MX finding and keeps the DMARC check', async () => {
  const f = await scan({ ...base, 'example.com/MX': null });
  assert.ok(!titles(f).some((t) => /MX/.test(t)));
  assert.ok(titles(f).includes('Enforcing DMARC Policy Active'));
});

test('new findings have site-owner copy and Turkish text', async () => {
  const found = [
    ...(await scan({ ...base, 'example.com/TXT': ['v=spf1 -all', 'v=spf1 ~all'] })),
    ...(await scan({ ...base, '_dmarc.example.com/TXT': ['v=DMARC1; p=reject; pct=25'] })),
    ...(await scan({ ...base, 'example.com/MX': ['0 .'] })),
    ...(await scan({ ...base, 'example.com/MX': [] })),
  ].filter((f) => /Multiple SPF|pct|MX/.test(f.title));
  assert.equal(found.length, 4, titles(found).join(' | '));
  for (const f of found) {
    for (const lang of ['en', 'tr']) assert.ok(getFindingCopy(f, lang).why, `${lang} copy for ${f.title}`);
    assert.notEqual(translateTitle(f.title, 'tr'), f.title, `tr title for ${f.title}`);
    assert.notEqual(translateEvidence(f.evidence, 'tr'), f.evidence, `tr evidence for ${f.title}`);
    assert.notEqual(translateRecommendation(f.recommendation, 'tr'), f.recommendation, `tr recommendation for ${f.title}`);
  }
});

const xfo = (headers) => getHeaderSummary(new Headers(headers)).find((h) => h.name === 'x-frame-options').status;

test('frame-ancestors * or a bare scheme does not protect against framing', () => {
  assert.notEqual(xfo({ 'content-security-policy': 'frame-ancestors *' }), 'present');
  assert.notEqual(xfo({ 'content-security-policy': "default-src 'self'; frame-ancestors 'self' https:" }), 'present');
  assert.notEqual(xfo({ 'content-security-policy': 'frame-ancestors HTTP:' }), 'present');
  assert.notEqual(xfo({ 'content-security-policy': 'frame-ancestors data:' }), 'present');
  // With CSP frame-ancestors present the browser ignores X-Frame-Options
  assert.equal(xfo({ 'content-security-policy': 'frame-ancestors *', 'x-frame-options': 'DENY' }), 'weak');
});

test('a restrictive frame-ancestors still counts as protection', () => {
  assert.equal(xfo({ 'content-security-policy': "frame-ancestors 'none'" }), 'present');
  assert.equal(xfo({ 'content-security-policy': "frame-ancestors 'self'; script-src 'self'" }), 'present');
  assert.equal(xfo({ 'content-security-policy': 'frame-ancestors https://partner.example.com' }), 'present');
  assert.equal(xfo({ 'x-frame-options': 'SAMEORIGIN' }), 'present');
  assert.equal(xfo({}), 'missing');
});

test('private network hosts are recognised, public ones are not', () => {
  for (const h of ['localhost', 'app.localhost', 'printer.local', '127.0.0.1', '10.0.0.5', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '169.254.169.254', '100.64.0.1', '[::1]', 'fd00::1', 'fe80::1', '0.0.0.0']) {
    assert.equal(isPrivateHost(h), true, h);
  }
  for (const h of ['example.com', '8.8.8.8', '172.32.0.1', '172.15.0.1', '192.169.0.1', '100.128.0.1', '2606:4700::1111', 'local.example.com']) {
    assert.equal(isPrivateHost(h), false, h);
  }
});

const stored = (key) => analyzeClientStorage({ localStorage: { [key]: 'hunter2xyz' } }, 'https://a.com').length;

test('"min" inside "admin" or "terminal" does not hide a stored password', () => {
  for (const key of ['adminPassword', 'admin_password', 'terminalPasswd']) assert.equal(stored(key), 1, key);
  for (const key of ['passwordMinLength', 'passwordMin', 'password_max', 'rememberPassword']) assert.equal(stored(key), 0, key);
});

test('X-Runtime carries a duration, and the advice names the middleware that sends it', () => {
  const [f] = detectHeaderDisclosure(new Headers({ 'x-runtime': '0.012' }), 'https://a.com');
  assert.ok(f, 'no finding');
  assert.equal(f.confidence, 'medium');
  assert.match(f.recommendation, /Rack::Runtime/);
  assert.match(translateRecommendation(f.recommendation, 'tr'), /Canlı ortamda.*Rack::Runtime/);
});

test('a public host that only starts like an internal label is not internal', () => {
  const leak = (href) => detectDnsPrefetchLeakage(`<link rel="dns-prefetch" href="${href}">`, 'https://a.com').length;
  for (const h of ['//fonts.test-cdn.com', 'https://a.local-news.com', '//cdn.example.com/x.test.js']) assert.equal(leak(h), 0, h);
  for (const h of ['//db.internal', 'https://api.staging.example.com/', '//nas.lan:8080']) assert.equal(leak(h), 1, h);
});

test('the grade label does not claim a severity that no finding has', () => {
  const grade = (severity, n) => calculateCompliance(Array.from({ length: n }, (_, i) =>
    createFinding({ category: 'headers', title: `x${i}`, severity, confidence: 'high', url: 'https://a.com' }))).letterGrade;
  assert.deepEqual([grade('medium', 4).grade, grade('medium', 4).label], ['C', 'Several medium-severity issues']);
  assert.deepEqual([grade('low', 6).grade, grade('low', 6).label], ['B', 'Several low-severity issues']);
  assert.equal(grade('medium', 4).labelTr, 'Birden fazla orta önemde sorun');
  assert.equal(grade('low', 6).labelTr, 'Birden fazla düşük önemde sorun');
  assert.equal(grade('high', 1).label, 'High-severity issue found');
  assert.equal(grade('medium', 1).label, 'Medium-severity issues found');
});

test('hrefs inside comments and script bodies are not links', () => {
  const html = `<!-- <a href="/old">x</a> --><!--><a href="/after-empty-comment">y</a>
    <script>var t = '<!-- <a href="/tpl">';</script><SCRIPT src="/app.js"></SCRIPT><a href="/real">z</a>
    <!-- <script> --><a href="/last">w</a>`;
  assert.deepEqual(extractLinks(html, 'https://a.com/').links.map((l) => l.value), ['/after-empty-comment', '/app.js', '/real', '/last']);
});

test('numeric and named entities in a href are decoded', () => {
  const { links, base } = extractLinks('<base href="/d&#x2F;"><a href="a?x=1&#38;y=2&amp;z=3">y</a>', 'https://a.com/');
  assert.equal(links[0].value, 'a?x=1&y=2&z=3');
  assert.equal(base, 'https://a.com/d/');
});

test('IPv4-mapped IPv6 literals are private when the IPv4 address is', () => {
  const host = (ip) => new URL(`http://[::ffff:${ip}]/`).hostname;
  for (const ip of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254']) assert.equal(isPrivateHost(host(ip)), true, ip);
  assert.equal(isPrivateHost(host('8.8.8.8')), false);
});

// Records every request; files maps url -> body, anything else answers 404
function stubSite(files) {
  const calls = [];
  globalThis.fetch = async (url) => {
    calls.push(url);
    return new Response(files[url] || '', { status: url in files ? 200 : 404 });
  };
  return calls;
}
const discover = (site) => discoverSitemapUrls(site, { timeout: 1000, signal: new AbortController().signal, limit: 10, log() {} });

test('robots.txt and sitemap index cannot send a public scan to private addresses', async () => {
  const calls = stubSite({
    'https://a.com/robots.txt': 'Sitemap: http://192.168.1.1/s.xml\nSitemap: http://[::ffff:127.0.0.1]/s.xml\nSitemap: https://a.com/index.xml',
    'https://a.com/index.xml': '<sitemapindex><sitemap><loc>http://localhost:8080/child.xml</loc></sitemap><sitemap><loc>http://169.254.169.254/x.xml</loc></sitemap></sitemapindex>',
  });
  await discover('https://a.com/');
  assert.deepEqual(calls, ['https://a.com/robots.txt', 'https://a.com/index.xml', 'https://a.com/sitemap.xml']);
});

test('someone scanning their own localhost still gets its sitemaps', async () => {
  const calls = stubSite({ 'http://localhost:3000/robots.txt': 'Sitemap: http://127.0.0.1:3000/s.xml' });
  await discover('http://localhost:3000/');
  assert.ok(calls.includes('http://127.0.0.1:3000/s.xml'), calls.join(' '));
});

test('a public page cannot make the script check probe the local network', async () => {
  const calls = stubSite({});
  await detectBrokenLinkHijacking(['http://192.168.1.1/a.js', 'https://cdn.example.net/b.js'], 'https://a.com/');
  assert.deepEqual(calls, ['https://cdn.example.net/b.js']);
});

test('private targets count only when the scanned site is public', () => {
  assert.equal(isPrivateTarget('http://10.0.0.1/', 'https://a.com/'), true);
  assert.equal(isPrivateTarget('http://10.0.0.1/', 'http://localhost/'), false);
  assert.equal(isPrivateTarget('https://b.com/', 'https://a.com/'), false);
  assert.equal(isPrivateTarget('not a url', 'https://a.com/'), false);
});

test('an HTML page with status 200 is not a security.txt', async () => {
  const check = async (body, status = 200) => {
    globalThis.fetch = async (url, init) => new Response(init.method === 'HEAD' ? null : body, { status });
    return (await checkSecurityTxt('https://a.com/'))[0].title;
  };
  assert.equal(await check('<!doctype html>\n<div id="root"></div>'), 'No security.txt Found');
  assert.equal(await check('<html><pre>\nContact: x</pre></html>'), 'No security.txt Found');
  assert.equal(await check('# our policy\nContact: mailto:security@a.com\nExpires: 2027-01-01T00:00:00Z'), 'security.txt Found');
  assert.equal(await check('contact : https://a.com/report'), 'security.txt Found');
  assert.equal(await check('', 404), 'No security.txt Found');
});

test('CloudFront, API Gateway and load balancer traces do not prove AWS WAF', () => {
  const waf = (headers, cookies = []) => detectWaf(new Headers(headers), cookies, 'https://a.com').map((f) => f.title).join();
  assert.equal(waf({ 'x-amz-cf-id': 'abc' }), '');
  assert.equal(waf({ 'x-amzn-requestid': 'abc' }, ['AWSALBTG=1', 'awsalbcors=1']), '');
  assert.match(waf({ 'x-amzn-waf-action': 'challenge' }), /AWS WAF/);
  assert.match(waf({}, ['aws-waf-token=1; Path=/']), /AWS WAF/);
});

test('AngularJS is the 1.x line only', () => {
  const libs = (file) => detectVulnerableLibraries([`https://a.com/${file}`], [], 'https://a.com').map((f) => f.title);
  for (const file of ['angular-17.0.0.js', 'angular-2.4.1.min.js', 'angular.11.1.0.js']) assert.deepEqual(libs(file), [], file);
  assert.match(libs('angular-1.8.2.min.js')[0], /AngularJS v1\.8\.2/);
  assert.match(libs('angularjs-1.5.0.js')[0], /AngularJS v1\.5\.0/);
});

const isSession = (name) => getCookieSummary([`${name}=1; Path=/`], true)[0].isSession;

test('user_lang and similar are preferences', () => {
  for (const name of ['user_lang', 'user-locale', 'userTheme', 'user_timezone']) assert.equal(isSession(name), false, name);
  assert.ok(analyzeCookies(['user_lang=tr; Path=/'], 'https://a.com', true).every((f) => f.severity === 'low'));
});

test('session cookies stay session cookies', () => {
  for (const name of ['session_id', 'auth_token', 'user_token', 'PHPSESSID', 'user', 'user_id', 'user_session', 'user_lang_token']) {
    assert.equal(isSession(name), true, name);
    const f = analyzeCookies([`${name}=1; Path=/`], 'https://a.com', true);
    assert.equal(f.filter((x) => x.severity === 'medium').length, 2, name);
  }
});

test('a hostile page full of unclosed tags does not freeze the link extractor', () => {
  for (const piece of ['<script ', '<a ', '<base ', '<!--', '<link rel=a ', ' rel=a']) {
    for (const end of ['', '>']) {
      const start = performance.now();
      extractLinks(`<link${piece.repeat(200000)}${end}`, 'https://a.com/');
      assert(performance.now() - start < 2000, `${piece}${end}`);
    }
  }
  assert.deepEqual(extractLinks('<a title="1 < 2" href="/kept">x</a><a href="/open', 'https://a.com/').links.map((l) => l.value), ['/kept']);
});

test('forms are read from raw HTML and an unclosed form tag costs nothing', () => {
  const forms = parseForms('<form action="/login" method="post"><input name="p" type="password"></form><form action="/open', 'https://a.com/');
  assert.equal(forms.length, 1);
  assert.equal(forms[0].inputs[0].type, 'password');
  const start = performance.now();
  parseForms('<form '.repeat(160000), 'https://a.com/');
  assert(performance.now() - start < 2000);
});

test('an http root that only redirects to another http page is not an HTTPS redirect', async () => {
  const titles = async (finalUrl) => {
    // redirect: 'manual' hides the target; only a followed redirect shows where it ends.
    globalThis.fetch = async (url, init) => (init.redirect === 'manual'
      ? { type: 'opaqueredirect', status: 0, url }
      : { type: 'basic', status: 200, url: finalUrl });
    return (await checkHttpToHttpsRedirect('https://a.com/')).map((f) => f.title);
  };
  assert.deepEqual(await titles('https://a.com/'), ['HTTP to HTTPS Redirect Configured']);
  assert.deepEqual(await titles('http://a.com/home'), ['HTTP Version Accessible — No Redirect to HTTPS']);
});
