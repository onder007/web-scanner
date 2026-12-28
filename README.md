# Web Scanner

A Chrome extension that finds the broken links on a website and checks how safe the site looks from the outside. It is free, needs no account and has no scan limit. Every scan runs in your browser.

![Link report: 7 broken links, each with the page it is on](docs/links.png)

## What it does

**Broken links.** Enter a site and the extension crawls its pages. It can also read a `sitemap.xml` or check a list of addresses you paste. For each broken link you see the status, the page it is on, the link text and the redirect chain. You can skip folders, leave out external links, slow the scan down or set a maximum number of URLs.

**Security checks.** One scan covers HTTPS, security headers, Content Security Policy, cookies, forms, CORS, third-party scripts, JavaScript libraries with known holes, keys left in the page source, public source maps and the SPF, MX and DMARC records of the domain. You get a letter grade and a list that starts with what to fix first.

**The fix.** Each finding shows the evidence and why it matters. Where a server setting solves the problem, you can copy the config for Nginx, Apache, Cloudflare, Next.js, Vite, Express or PHP.

![Security report: grade C, the finding list and the evidence for one finding](docs/security.png)

**Whole site.** The page checks also run on up to 200 pages of a link scan. The report groups them by finding, so you can tell a problem of one page from a problem of the server.

**Reports.** Print a client report with your name and logo, copy a plain-text summary for a developer or export JSON and CSV. The history keeps the last 30 security scans and the last 30 link scans. It shows what changed since the previous scan.

![Client report editor with a preview of the printed page](docs/report.png)

**Network Inspector.** It lists the requests a site makes while it loads, with status and response headers. It records the site you scan and leaves your other tabs alone.

The interface is in English and Turkish, light and dark. It opens as a popup, in Chrome's side panel or in a full tab.

## Install

1. Download `web-scanner-1.0.0.zip` from the [latest release](https://github.com/onder007/web-scanner/releases/latest) and unzip it.
2. Open `chrome://extensions` and turn on Developer mode.
3. Click "Load unpacked" and pick the unzipped folder.

You need Chrome 116 or newer. Chrome does not update an extension you load this way. For a new version, replace the files in the folder and press the reload button on the extension's card.

To build it yourself, run this and load the `dist` folder:

```bash
npm ci
npm run build
```

## What it reads and sends

The extension has no server, no analytics and no account.

- A scan requests the pages of the site you enter and the links on them, without your cookies.
- A security scan also requests a few public files of that site: `robots.txt`, `security.txt`, up to 8 of its own scripts and their source maps. It sends a header-only request to up to 10 third-party script hosts to see whether they still exist.
- The domain name goes to Cloudflare's public DNS service (`cloudflare-dns.com`), which returns the SPF, MX and DMARC records.
- If the site is open in your active tab, a security scan reads that page too: HTML, forms, scripts and the names and values in its local and session storage. This happens on your computer. A result names the storage key and the length of the value but leaves the value itself out.
- Results, history and settings stay in the extension's storage. The on/off switches of the security checks use Chrome sync storage.

| Permission | Why |
|---|---|
| Access to websites, asked on your first scan | To request the pages and links you scan |
| `activeTab` and `scripting` | To offer the open tab as the target, read it during a security scan and outline a broken link when you press "Open page" |
| `webRequest` | To follow the redirects and cookie headers of its own requests and to fill the Network Inspector while it records |
| `storage` | Settings, results and history |
| `sidePanel` | To open next to the page |

## What it can't tell you

- The checks are passive. The extension sends no attack payloads, so a good grade does not prove that a site is secure.
- A finding can be a false alarm. Check it before you act on it.
- The link crawler reads the HTML the server sends. It does not find links that JavaScript adds later.
- Requests carry no cookies, so a scan does not get past a login.
- Some sites answer automated requests with 403. Such a link counts as broken although it opens in your browser.

Scan sites that you own or may test.

## Tests

```bash
npm test                 # unit tests with Node's built-in runner
npm run check:i18n       # English and Turkish have the same keys
python scripts/e2e.py    # the built extension in a real Chromium, against a small local shop
```

`scripts/e2e.py` needs Playwright for Python; the setup is at the top of the file. `scripts/load_test.py` scans a local site with 60,000 links.

## Code

| Path | Content |
|---|---|
| `src/background.js` | Service worker: link crawler, security scan and Network Inspector |
| `src/scan/` | Link extraction, sitemaps, request tracing, whole-site checks |
| `src/security/` | One file per check, the grade and the fix code |
| `src/screens/`, `src/components/` | React screens and shared parts |
| `src/report/` | Printable report |
| `src/utils/strings/` | English and Turkish texts |

## License

MIT
