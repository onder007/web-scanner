"""A small fictional shop with a few realistic problems, served locally for scripts/e2e.py.

To click around by hand:  python scripts/demo_site.py
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8899

NAV = '<a href="/">Home</a> <a href="/shop">Shop</a> <a href="/blog/">Blog</a> <a href="/about">About</a>'
PAGES = {
    "/": f"""<h1>Northwind Outfitters</h1>{NAV}<p><a href="/products/rain-jacket">Rain jacket</a>
      <a href="/products/trail-boots">Trail boots</a> <a href="/products/summer-sale-2023">Summer sale</a>
      <a href="http://partners.example.net/catalog">Partner catalog</a> <a href="http://partners.example.net/old-offer">Old offer</a>
      <a href="/size-guide.pdf">Size guide</a></p><form action="http://www.example.com/newsletter" method="post"><input name="email"></form>
      <script src="/assets/app.js"></script>""",
    "/products/": f"<h1>Products</h1>{NAV}<a href='/products/rain-jacket'>Rain jacket</a> <a href='/products/tent-2p'>Tent</a>",
    "/products/rain-jacket": f"<h1>Rain jacket</h1>{NAV}<a href='/reviews/rain-jacket'>Reviews</a> <img src='/img/rain-jacket.jpg'>",
    "/products/trail-boots": f"<h1>Trail boots</h1>{NAV}<a href='/products/trail-boots-v1'>Older model</a>",
    "/blog/": f"<h1>Blog</h1>{NAV}<a href='/blog/packing-list'>Packing list</a> <a href='/blog/winter-camping-tips'>Winter camping</a>",
    "/blog/packing-list": f"<h1>Packing list</h1>{NAV}<a href='http://partners.example.net/catalog'>Partner</a> <a href='/blog/gear-guide-2022'>Gear guide</a>",
    "/about": f"<h1>About</h1>{NAV}<a href='/careers'>Careers</a> <a href='mailto:hello@example.com'>Mail</a>",
    "/careers": f"<h1>Careers</h1>{NAV}",
    "/reviews/rain-jacket": f"<h1>Reviews</h1>{NAV}",
}
GONE = {"/products/summer-sale-2023": 404, "/products/trail-boots-v1": 410, "/blog/gear-guide-2022": 404,
        "/img/rain-jacket.jpg": 404, "/products/tent-2p": 404}
BIG = 200  # links on /big
APP_JS = b"fetch('/api/v1/cart');fetch('/api/v1/orders/history');const adminUrl='/internal/admin/reports';"


class Demo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def version_string(self):  # the Server header the scan reports (not "BaseHTTP/0.6 Python/...")
        return "nginx/1.18.0"

    def send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        host, path = self.headers.get("Host", "").split(":")[0], self.path.split("?")[0]
        if host == "partners.example.net":
            return self.send(200 if path == "/catalog" else 404, b"<h1>Partner</h1>")
        if path == "/big":
            links = "".join(f'<a href="/big/p{i}">p{i}</a> ' for i in range(BIG))
            return self.send(200, f"<!doctype html><title>Big</title>{links}".encode())
        if path.startswith("/big/p"):
            return self.send(200, b"<!doctype html><title>p</title>ok")
        if path == "/shop":
            return self.send(301, extra=[("Location", "/products/")])
        if path == "/robots.txt":
            return self.send(200, b"User-agent: *\nDisallow: /internal/admin/\n", "text/plain")
        if path == "/assets/app.js":
            return self.send(200, APP_JS, "application/javascript")
        if path == "/size-guide.pdf":
            return self.send(200, b"%PDF-1.4", "application/pdf")
        if path in GONE:
            return self.send(GONE[path], b"<h1>Not found</h1>")
        if path in PAGES:
            html = f"<!doctype html><html><head><title>Northwind</title></head><body>{PAGES[path]}</body></html>"
            return self.send(200, html.encode(), extra=[("Set-Cookie", "session_id=8f2c1a; Path=/")])
        return self.send(404, b"<h1>Not found</h1>")


if __name__ == "__main__":
    print(f"http://localhost:{PORT}/")
    ThreadingHTTPServer(("127.0.0.1", PORT), Demo).serve_forever()
