"""Large scan check: a local site with N links and no URL limit, then a maximum set by the user.

Needs the same setup as e2e.py. Run after `npm run build`:  python scripts/load_test.py [N]
Reports time, results and what was persisted to storage.session.
"""
import json
import shutil
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
N = int(sys.argv[1]) if len(sys.argv) > 1 else 60000
PORT = 8898


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            body = ("<!doctype html><title>Huge</title>" + "".join(f'<a href="/p{i}">p{i}</a>' for i in range(N))).encode()
            code = 200
        elif path.startswith("/p") and path[2:].isdigit():
            code = 404 if int(path[2:]) % 1000 == 0 else 200  # one broken link per thousand
            body = b"<!doctype html><title>p</title>ok"
        else:
            code, body = 404, b"no"
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def main():
    ThreadingHTTPServer.request_queue_size = 512
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ext = Path(tempfile.mkdtemp()) / "ext"
    shutil.copytree(ROOT / "dist", ext)
    m = json.loads((ext / "manifest.json").read_text())
    m["host_permissions"] = ["*://*/*"]
    (ext / "manifest.json").write_text(json.dumps(m))
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            tempfile.mkdtemp(), headless=True, channel="chromium",
            args=["--no-proxy-server", f"--disable-extensions-except={ext}", f"--load-extension={ext}",
                  f"--host-resolver-rules=MAP huge.test 127.0.0.1:{PORT}"])
        sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        base = f"chrome-extension://{sw.url.split('/')[2]}"
        pg = ctx.new_page()
        pg.goto(f"{base}/index.html?view=tab#links")
        pg.wait_for_timeout(800)

        def run(options, label):
            t0 = time.time()
            pg.evaluate(f"chrome.runtime.sendMessage({{ action: 'start_scan', url: 'http://huge.test/', options: {json.dumps(options)}, lang: 'en' }})")
            s = {}
            while True:
                pg.wait_for_timeout(2000)
                s = pg.evaluate("chrome.runtime.sendMessage({ action: 'get_state' }).then(r => ({ status: r.status, n: r.results.length, stats: r.stats, notQueued: r.notQueued }))")
                if s["status"] in ("completed", "stopped", "error") or time.time() - t0 > 1800:
                    break
            pg.wait_for_timeout(4000)  # let the last persist land
            saved = pg.evaluate("""chrome.storage.session.get('crawlState').then(r => {
                const c = r.crawlState; if (!c) return null;
                return { status: c.status, results: c.results.length, slim: !!c.slim, bytes: JSON.stringify(c).length }; })""")
            ui = pg.inner_text("main")[:120].replace("\n", " ")
            print(f"[{label}] {s['status']} in {time.time() - t0:.0f}s · results {s['n']} · scanned {s['stats']['scannedUrls']} "
                  f"· notQueued {s['notQueued']} · saved {saved} · UI: {ui}", flush=True)
            return s, saved

        s, saved = run({"maxUrls": 0, "maxConcurrency": 10, "delay": 0}, f"no limit, {N} links")
        ok1 = s["status"] == "completed" and s["n"] == N + 1 and s["notQueued"] == 0
        ok2 = saved is not None and saved["status"] == "completed"
        s2, _ = run({"maxUrls": 500, "maxConcurrency": 10, "delay": 0}, "user cap 500")
        ok3 = s2["n"] <= 500 and s2["notQueued"] > 0
        print(f"\nPASS every URL checked: {ok1}\nPASS saved state is not 'running': {ok2}\nPASS user-set cap still applies: {ok3}")
        ctx.close()
    server.shutdown()
    sys.exit(0 if ok1 and ok2 and ok3 else 1)


if __name__ == "__main__":
    main()
