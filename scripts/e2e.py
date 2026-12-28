"""End-to-end check of the built extension in a real Chromium against the local demo shop (demo_site.py).

Needs Python 3.10+ and Playwright:  pip install playwright && playwright install chromium
Run after `npm run build`:  python scripts/e2e.py
Prints PASS/FAIL per check and exits 1 on any failure. Headless; no real site is scanned.
Not covered: the host permission prompt (granted in the test copy of the manifest).
"""
import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

os.environ.setdefault("PW_EXPERIMENTAL_SERVICE_WORKER_NETWORK_EVENTS", "1")
from playwright.sync_api import sync_playwright  # noqa: E402

from demo_site import BIG, PORT, Demo  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ALLOWED_HOSTS = {"www.example.com", "partners.example.net", "cloudflare-dns.com"}
SHOP = "http://www.example.com/"

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)


def main():
    ThreadingHTTPServer.request_queue_size = 256
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Demo)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    ext = Path(tempfile.mkdtemp()) / "ext"
    shutil.copytree(ROOT / "dist", ext)
    manifest = json.loads((ext / "manifest.json").read_text())
    check("manifest: no install-time host permissions", manifest.get("host_permissions") == [])
    check("manifest: optional *://*/* only", manifest.get("optional_host_permissions") == ["*://*/*"])
    manifest["host_permissions"] = ["*://*/*"]  # headless Chromium cannot answer the prompt
    (ext / "manifest.json").write_text(json.dumps(manifest))

    rules = f"MAP www.example.com 127.0.0.1:{PORT}, MAP partners.example.net 127.0.0.1:{PORT}"
    hosts, errors, partner_reqs = set(), [], []
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            tempfile.mkdtemp(), headless=True, channel="chromium",
            args=["--no-proxy-server", f"--disable-extensions-except={ext}", f"--load-extension={ext}",
                  f"--host-resolver-rules={rules}"])

        def track(r):  # only the extension's own requests (pages and service worker)
            try:
                origin = r.frame.url if r.frame else "sw"
            except Exception:
                origin = "sw"
            if r.url.startswith("http") and (origin == "sw" or origin.startswith("chrome-extension://")):
                host = r.url.split("/")[2].split(":")[0]
                hosts.add(host)
                if host == "partners.example.net":
                    partner_reqs.append(r.url)
        ctx.on("request", track)
        sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        base = f"chrome-extension://{sw.url.split('/')[2]}"
        setup = ctx.new_page()  # checks below read English UI text
        setup.goto(f"{base}/options.html")
        setup.evaluate("localStorage.setItem('web_scanner_lang', 'en')")
        setup.close()

        def page(view="", w=800, h=600):
            pg = ctx.new_page()
            pg.set_viewport_size({"width": w, "height": h})
            pg.on("console", lambda m: m.type == "error" and errors.append(f"{view}: {m.text[:120]} @ {(m.location or {}).get('url', '')[:100]}"))
            pg.on("pageerror", lambda e: errors.append(f"{view}: {str(e)[:160]}"))
            pg.goto(f"{base}/index.html{view}")
            pg.wait_for_timeout(700)
            return pg

        def wait_state(pg, action, done, tries=180):
            s = None
            for _ in range(tries):
                s = pg.evaluate(f"chrome.runtime.sendMessage({{ action: '{action}' }})")
                if s and done(s):
                    return s
                pg.wait_for_timeout(250)
            return s or {}

        def link_scan(pg, url, options=None):
            if options is None and pg.locator("#lu").count():  # empty state: the form, as a user does it
                pg.fill("#lu", url)
                pg.click("form.field button[type=submit]")
            else:  # a report is open: start the next scan the way the UI does (useLinkScan.start)
                pg.evaluate("([url, options]) => chrome.runtime.sendMessage({ action: 'start_scan', url, options, lang: 'en' })",
                            [url, options or {}])
            pg.wait_for_timeout(500)
            s = wait_state(pg, "get_state", lambda s: s.get("status") in ("completed", "stopped", "error"))
            pg.wait_for_timeout(800)
            return s

        # ── Network Inspector without a site: nothing to watch, so nothing is recorded ──
        pg = page("#network")
        pg.locator(".ntools button").first.click()
        pg.wait_for_timeout(400)
        state = pg.evaluate("chrome.runtime.sendMessage({ action: 'get_security_state' })")
        check("network: does not start without a site", not state["isNetworkLoggingEnabled"] and "Scan a site" in pg.inner_text("main"))
        pg.close()

        # ── Links ───────────────────────────────────────────────────────────
        pg = page("#links")
        s = link_scan(pg, SHOP)
        rows = s.get("results", [])
        broken = [r for r in rows if r.get("statusCode") == 0 or (r.get("finalStatus") or 0) >= 400]
        check("links: scan completes", s.get("status") == "completed", s.get("status"))
        check("links: finds 19 links, 7 broken", len(rows) == 19 and len(broken) == 7, f"{len(rows)} / {len(broken)}")
        shop = next((r for r in rows if r["url"].endswith("/shop")), {})
        check("links: redirect chain recorded (/shop 301 -> /products/)", len(shop.get("chain") or []) > 1)
        check("links: broken links list the page they are on", all(r.get("sources") for r in broken))
        head = " ".join(pg.inner_text("main").split()[:12])
        check("links: report shows 7 broken", head.startswith("7 broken"), head)

        n0 = len(partner_reqs)  # "Also check external links" off: partner links are not even requested
        rows = link_scan(pg, SHOP, {"external": False}).get("results", [])
        check("links: external off sends no external requests", n0 > 0 and len(partner_reqs) == n0 and rows
              and not any(r.get("kind") == "external" for r in rows), f"{n0} before, {len(partner_reqs) - n0} after, {len(rows)} rows")

        s = link_scan(pg, SHOP + "big")
        check("links: no limit per scan", len(s["results"]) == BIG + 1 and s["notQueued"] == 0 and pg.locator(".limit").count() == 0,
              f"{len(s['results'])} results, {s['notQueued']} skipped")
        s = link_scan(pg, SHOP + "big", {"maxUrls": 50})
        check("links: a maximum set by the user still applies", len(s["results"]) == 50 and s["notQueued"] == BIG + 1 - 50
              and pg.locator(".limit").count() == 1, f"{len(s['results'])} results, {s['notQueued']} skipped")
        pg.close()

        # ── Security ────────────────────────────────────────────────────────
        pg = page("#home")
        pg.fill("#u", SHOP)
        pg.click("form.field button[type=submit]")
        sec = wait_state(pg, "get_security_state", lambda s: not s.get("isRunning") and s.get("findings"))
        pg.wait_for_timeout(1500)
        check("security: scan returns findings", len(sec.get("findings") or []) >= 5, f"{len(sec.get('findings') or [])} findings")
        check("security: report opens with the first finding", pg.url.endswith("#security") and pg.locator(".fhead").count() >= 1)
        check("security: the finding shows fix code", pg.locator(".code").count() >= 1)
        pg.close()

        pg = page("#links")
        link_scan(pg, SHOP, {})
        pg.goto(f"{base}/index.html#site")
        pg.wait_for_timeout(1500)
        text = pg.inner_text("main")
        check("whole site: findings of 9 pages", "9 pages" in text, text[:60].replace("\n", " "))
        pg.goto(f"{base}/index.html#history")
        pg.wait_for_timeout(800)
        check("history: lists past scans", pg.locator("button:has-text('Open report')").count() >= 2)
        pg.goto(f"{base}/index.html#report")
        pg.wait_for_timeout(800)
        pg.fill("#rp-agency", "E2E Studio")
        pg.wait_for_timeout(400)
        check("client report: preview uses the agency name", "E2E Studio" in pg.inner_text("main"))
        pg.goto(f"{base}/index.html#send")
        pg.wait_for_timeout(800)
        check("send to developer: text includes fix code", "add_header" in pg.inner_text("main"))

        # ── Network Inspector: only the scanned site is recorded ────────────
        pg.goto(f"{base}/index.html#network")
        pg.wait_for_timeout(500)
        pg.locator(".ntools button").first.click()
        pg.wait_for_timeout(500)
        for url in ("http://partners.example.net/catalog", SHOP + "about"):
            tab = ctx.new_page()
            tab.goto(url)
            tab.close()
        logs = pg.evaluate("chrome.runtime.sendMessage({ action: 'get_security_state' }).then((r) => r.networkLogs.map((l) => l.url))")
        check("network: records the scanned site only", SHOP + "about" in logs and not any("partners" in u for u in logs), f"{len(logs)} requests")
        pg.close()

        for surface, w, h in (("?view=panel#security", 400, 800), ("?view=tab#links", 1280, 800)):
            pg = page(surface, w, h)
            check(f"surface {surface} renders", len(pg.inner_text("body").strip()) > 50)
            pg.close()
        ctx.close()
    server.shutdown()

    unexpected = sorted(hosts - ALLOWED_HOSTS)
    check("requests go to the scanned site, its links and Cloudflare DNS only", not unexpected, ", ".join(unexpected))
    check("no console errors", not errors, " | ".join(errors[:3]))
    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
