// src/security/fixSnippetsEngine.js
// Produces copyable fix snippets per platform for security findings.
// Platform keys are fixed: nginx, apache, cloudflare, nextjs, vite, express, php, html, dns.

export const PLATFORMS = ['nginx', 'apache', 'cloudflare', 'nextjs', 'vite', 'express', 'php', 'html', 'dns'];

const LABELS = {
  nginx: 'Nginx', apache: 'Apache', cloudflare: 'Cloudflare', nextjs: 'Next.js', vite: 'Vite',
  express: 'Express', php: 'PHP', html: 'HTML', dns: 'DNS',
};

// { platform, label, file, code, note? }, note: { en, tr }
const snip = (platform, file, code, extra = {}) => ({ platform, label: LABELS[platform], file, code, ...extra });

const nextHeadersConfig = (pairs) => `module.exports = {\n  async headers() {\n    return [{\n      source: '/(.*)',\n      headers: [\n${pairs.map(([k, v]) => `        { key: '${k}', value: ${JSON.stringify(v)} },`).join('\n')}\n      ],\n    }];\n  },\n};`;

// Snippets that set a single response header (server, CDN, framework)
function headerFix(name, value, extra = {}) {
  const js = JSON.stringify(value);
  return [
    snip('nginx', 'nginx.conf (server block)', `add_header ${name} "${value}" always;`, extra),
    snip('apache', '.htaccess or httpd.conf', `<IfModule mod_headers.c>\n  Header always set ${name} "${value}"\n</IfModule>`, extra),
    snip('cloudflare', 'Rules → Transform Rules → Modify Response Header', `Operation: Set static\nHeader name: ${name}\nValue: ${value}`, extra),
    snip('nextjs', 'next.config.js', nextHeadersConfig([[name, value]]), { ...extra, header: [name, value] }),
    snip('express', 'app.js', `app.use((req, res, next) => {\n  res.setHeader('${name}', ${js});\n  next();\n});`, extra),
    snip('php', 'index.php (top)', `header(${JSON.stringify(`${name}: ${value}`)});`, extra),
  ];
}

const HSTS = 'max-age=31536000';
const HSTS_PRELOAD = 'max-age=31536000; includeSubDomains; preload';
const PRELOAD_NOTE = {
  en: 'Only add includeSubDomains and preload when every subdomain works over HTTPS. Preload is hard to undo: getting off the browser lists takes months, and it also needs a submission at hstspreload.org.',
  tr: "includeSubDomains ve preload'u yalnızca tüm alt alan adlarınız HTTPS ile çalışıyorsa ekleyin. Preload'u geri almak zordur: tarayıcı listelerinden çıkmak aylar sürer. Ayrıca hstspreload.org'a başvuru gerekir.",
};
const CSP = "default-src 'self'; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";
const CSP_NOTE = {
  en: 'This starter policy can block scripts, styles or fonts your site loads from other hosts. Try it first as Content-Security-Policy-Report-Only and add the hosts you need.',
  tr: 'Bu başlangıç politikası sitenizin başka sunuculardan yüklediği script, stil veya fontları engelleyebilir. Önce Content-Security-Policy-Report-Only olarak deneyin ve gereken sunucuları ekleyin.',
};

/**
 * Produces fix snippets per platform for a finding.
 * @param {Object} finding
 * @returns {Array<{ platform: string, label: string, file: string, code: string, note?: { en: string, tr: string },
 *   server: string, path: string }> | null}  server/path: copy of label/file for the old UI
 */
export function getFixSnippets(finding) {
  const snippets = buildSnippets(finding);
  return snippets ? snippets.map(({ header, ...s }) => ({ ...s, server: s.label, path: s.file })) : null;
}

function buildSnippets(finding) {
  if (!finding || finding.kind === 'pass') return null;
  const title = (finding.title || '').toLowerCase();
  const category = (finding.category || '').toLowerCase();
  const header = (finding.header || '').toLowerCase();

  // 0. No HTTPS or no HTTP to HTTPS redirect
  if (title === 'https not enabled' || title.startsWith('http version accessible')) {
    const note = {
      en: 'The site needs a valid TLS certificate first (for example free from Let\'s Encrypt, or from your host).',
      tr: "Önce sitenin geçerli bir TLS sertifikası olmalı (ör. Let's Encrypt'ten ücretsiz veya hosting firmanızdan).",
    };
    return [
      snip('nginx', 'nginx.conf', `server {\n  listen 80;\n  server_name example.com www.example.com;\n  return 301 https://$host$request_uri;\n}`, { note }),
      snip('apache', '.htaccess', `RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]`, { note }),
      snip('cloudflare', 'SSL/TLS → Edge Certificates', 'Always Use HTTPS: On'),
    ];
  }

  // 1. Strict-Transport-Security (HSTS): safe max-age first, preload separate and with a warning
  if (title.includes('strict-transport-security') || header === 'strict-transport-security') {
    const safe = headerFix('Strict-Transport-Security', HSTS).filter(s => s.platform !== 'php');
    const preload = headerFix('Strict-Transport-Security', HSTS_PRELOAD, { note: PRELOAD_NOTE })
      .filter(s => s.platform !== 'php')
      .map(s => ({ ...s, label: `${s.label} + preload` }));
    return [...safe, ...preload];
  }

  // 2. Content-Security-Policy (CSP)
  if (title.includes('content-security-policy') || header === 'content-security-policy') {
    return [
      ...headerFix('Content-Security-Policy', CSP, { note: CSP_NOTE }),
      snip('html', '<head>', `<meta http-equiv="Content-Security-Policy" content="${CSP.replace("; frame-ancestors 'self'", '')}">`, { note: CSP_NOTE }),
    ];
  }

  // 3. X-Frame-Options (Clickjacking)
  if (title.includes('x-frame-options') || header === 'x-frame-options') return headerFix('X-Frame-Options', 'SAMEORIGIN');

  // 4. X-Content-Type-Options
  if (title.includes('x-content-type-options') || header === 'x-content-type-options') return headerFix('X-Content-Type-Options', 'nosniff');

  // 5. Referrer-Policy
  if (title.includes('referrer-policy') || header === 'referrer-policy') {
    return [
      ...headerFix('Referrer-Policy', 'strict-origin-when-cross-origin'),
      snip('html', '<head>', '<meta name="referrer" content="strict-origin-when-cross-origin">'),
    ];
  }

  // 6. Permissions-Policy
  if (title.includes('permissions-policy') || header === 'permissions-policy') return headerFix('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

  // 7. Server or technology disclosure (Server, X-Powered-By)
  if (header === 'server' || header === 'x-powered-by' || title.includes('x-powered-by')) {
    return [
      snip('nginx', 'nginx.conf (http block)', 'server_tokens off;'),
      snip('apache', 'httpd.conf', 'ServerSignature Off\nServerTokens Prod'),
      snip('cloudflare', 'Rules → Transform Rules → Modify Response Header', 'Operation: Remove\nHeader name: X-Powered-By'),
      snip('nextjs', 'next.config.js', 'module.exports = {\n  poweredByHeader: false,\n};'),
      snip('express', 'app.js', "app.disable('x-powered-by');"),
      snip('php', 'php.ini', 'expose_php = Off'),
    ];
  }

  // 8. Cookie Security (Secure, HttpOnly, SameSite)
  if (category.includes('cookie') || title.includes('cookie')) {
    return [
      snip('nginx', 'nginx.conf (location with proxy_pass, Nginx 1.19.3+)', 'proxy_cookie_flags ~ secure httponly samesite=lax;'),
      snip('apache', '.htaccess or httpd.conf', '<IfModule mod_headers.c>\n  Header always edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"\n</IfModule>'),
      snip('express', 'app.js', "res.cookie('name', 'value', {\n  httpOnly: true,\n  secure: true,\n  sameSite: 'lax'\n});"),
      snip('php', 'php.ini', 'session.cookie_httponly = 1\nsession.cookie_secure = 1\nsession.cookie_samesite = "Lax"'),
    ];
  }

  // 9. Sensitive Resource (.env, .git)
  if (title.includes('environment file') || title.includes('.env') || title.includes('git repository')) {
    return [
      snip('nginx', 'nginx.conf (server block)', 'location ~ /\\.(env|git) {\n  deny all;\n  return 404;\n}'),
      snip('apache', '.htaccess', 'RedirectMatch 404 /\\.(env|git)'),
    ];
  }

  // 10. Tabnapping (target="_blank")
  if (title.includes('tabnapping') || title.includes('rel="noopener"')) {
    return [
      snip('html', 'Links with target="_blank"', '<a href="https://external.example" target="_blank" rel="noopener noreferrer">Visit link</a>'),
      snip('nextjs', 'Component', '<Link href="https://external.example" target="_blank" rel="noopener noreferrer">\n  External site\n</Link>'),
    ];
  }

  // 11. SPF
  if (title.includes('spf')) {
    return [snip('dns', 'DNS zone (your domain or DNS provider)', 'Name: @\nType: TXT\nValue: v=spf1 include:_spf.google.com ~all', {
      note: {
        en: 'Replace include:_spf.google.com with your mail provider. If the domain sends no email, use v=spf1 -all.',
        tr: 'include:_spf.google.com kısmını kendi e-posta sağlayıcınızla değiştirin. Alan adı hiç e-posta göndermiyorsa v=spf1 -all kullanın.',
      },
    })];
  }

  // 12. DMARC
  if (title.includes('dmarc')) {
    return [snip('dns', 'DNS zone (your domain or DNS provider)', 'Name: _dmarc\nType: TXT\nValue: v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com', {
      note: {
        en: 'Use your own report address. Read the reports for a few weeks before moving to p=reject; a wrong SPF or DKIM setup would block your own mail.',
        tr: 'Kendi rapor adresinizi yazın. p=reject\'e geçmeden önce birkaç hafta raporları okuyun; hatalı bir SPF veya DKIM ayarı kendi e-postalarınızı da engeller.',
      },
    })];
  }

  // 13. Source Map (.map) Exposure
  if (title.includes('source map') || title.includes('.map')) {
    return [
      snip('nginx', 'nginx.conf (server block)', 'location ~* \\.map$ {\n  deny all;\n  return 404;\n}'),
      snip('apache', '.htaccess', '<FilesMatch "\\.map$">\n  Require all denied\n</FilesMatch>'),
      snip('nextjs', 'next.config.js', 'module.exports = {\n  productionBrowserSourceMaps: false,\n};'),
      snip('vite', 'vite.config.js', 'export default defineConfig({\n  build: {\n    sourcemap: false\n  }\n});'),
    ];
  }

  // 14. PostMessage Origin Verification
  if (title.includes('postmessage')) {
    return [snip('html', 'Page script', "window.addEventListener('message', (event) => {\n  // Accept messages only from origins you trust\n  if (event.origin !== 'https://trusted.example') return;\n  // ...handle event.data\n});", { label: 'JavaScript' })];
  }

  // 15. JWT / Client Storage Leak
  if (title.includes('jwt token') || title.includes('stored in localstorage')) {
    return [snip('express', 'Login route', "// Send the token in an HttpOnly cookie instead of saving it in localStorage\nres.cookie('token', jwtToken, {\n  httpOnly: true,\n  secure: true,\n  sameSite: 'strict'\n});")];
  }

  return null;
}

// ── Platform selection ────────────────────────────────────────────────────────
// Order matters: the framework first if it can set its own headers, then the server, then the CDN.
const PLATFORM_SIGNALS = [
  ['nextjs', /next\.js/i, { en: 'The site appears to be built with Next.js.', tr: 'Site Next.js ile yapılmış görünüyor.' }],
  ['express', /\bexpress\b/i, { en: 'The server reports Express.', tr: 'Sunucu Express kullandığını bildiriyor.' }],
  ['nginx', /nginx|openresty/i, { en: 'The server identifies itself as Nginx.', tr: 'Sunucu kendini Nginx olarak tanıtıyor.' }],
  ['apache', /apache|litespeed/i, { en: 'The server identifies itself as Apache.', tr: 'Sunucu kendini Apache olarak tanıtıyor.' }],
  ['cloudflare', /cloudflare/i, { en: 'The site is served through Cloudflare.', tr: 'Site Cloudflare üzerinden sunuluyor.' }],
  ['php', /\bphp\b|wordpress|laravel|drupal/i, { en: 'The site runs on PHP.', tr: 'Site PHP üzerinde çalışıyor.' }],
];
const DEFAULT_REASON = {
  en: 'No server was detected, so Nginx is shown. Pick your platform if it is different.',
  tr: 'Sunucu tespit edilemedi, bu yüzden Nginx gösteriliyor. Farklıysa kendi platformunuzu seçin.',
};
// Only findings that report technology are read (so URLs in other evidence do not match by mistake)
const STACK_TITLE = /^(Technology Stack Identified|Server Version Disclosed|Backend Technology Disclosed|Security Gateway \/ WAF Detected|WordPress Detected|Drupal CMS Detected|CMS\/Generator Disclosed)/;

/**
 * Picks the default fix platform from the detected server or framework.
 * @param {Object[]} techStackFindings - findings (all may be passed, only technology findings are read)
 * @returns {{ platform: string, reason: { en: string, tr: string } }}
 */
export function pickPlatform(techStackFindings = []) {
  const text = techStackFindings
    .filter(f => STACK_TITLE.test(f.title || ''))
    .map(f => `${f.title}\n${f.evidence || ''}`)
    .join('\n');
  for (const [platform, re, reason] of PLATFORM_SIGNALS) {
    if (re.test(text)) return { platform, reason };
  }
  return { platform: 'nginx', reason: DEFAULT_REASON };
}

// ── Copy all fixes ──────────────────────────────────────────────────────────
const COMMENT = { nginx: '#', apache: '#', cloudflare: '#', dns: ';', nextjs: '//', vite: '//', express: '//', php: '//' };
const comment = (platform, text) => (platform === 'html' ? `<!-- ${text} -->` : `${COMMENT[platform]} ${text}`);
const UNIVERSAL = new Set(['dns', 'html']); // platform independent fixes (DNS record, page code)

/**
 * Joins the fixes of the findings for the selected platform into one text.
 * Takes the first snippet of that platform from each finding (second snippets with warnings, such as HSTS preload, are not added).
 * For findings with no snippet for the platform, the DNS or HTML snippet is used if any. The same code is written once.
 * On Next.js the headers are merged into one headers() block.
 * @param {Object[]} findings
 * @param {string} platform
 * @returns {{ platform: string, text: string, count: number, skipped: string[] }}
 *   count: number of code blocks in the text, skipped: technical titles of findings fixable only on other platforms
 */
export function allFixes(findings = [], platform = 'nginx') {
  const blocks = [];
  const seen = new Set();
  const skipped = [];
  const nextHeaders = new Map();
  for (const f of findings) {
    if (f.kind === 'pass') continue;
    const snippets = buildSnippets(f) || [];
    const s = snippets.find(x => x.platform === platform) || snippets.find(x => UNIVERSAL.has(x.platform));
    if (!s) {
      if (snippets.length) skipped.push(f.title);
      continue;
    }
    if (s.header) {
      if (!nextHeaders.has(s.header[0])) nextHeaders.set(s.header[0], s.header[1]);
      continue;
    }
    if (seen.has(s.code)) continue;
    seen.add(s.code);
    blocks.push(`${comment(s.platform, `${f.title} (${s.file})`)}\n${s.code}`);
  }
  if (nextHeaders.size) {
    blocks.unshift(`${comment('nextjs', 'Security headers (next.config.js)')}\n${nextHeadersConfig([...nextHeaders])}`);
  }
  return { platform, text: blocks.join('\n\n'), count: blocks.length, skipped: [...new Set(skipped)] };
}
