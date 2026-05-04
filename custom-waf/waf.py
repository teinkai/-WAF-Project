import http.server
import urllib.request
import urllib.parse
import urllib.error
import logging
import os
from datetime import datetime, timezone
from rules import check_request

# config
WAF_HOST = "0.0.0.0"
WAF_PORT = 9000
TARGET = "http://localhost:8080"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "waf.log")
BLOCK_PAGE = os.path.join(BASE_DIR, "block_page.html")

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(message)s",
    encoding="utf-8"
)

with open(BLOCK_PAGE, "rb") as f:
    BLOCK_HTML = f.read()


def write_log(ip, rule, payload, path):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"[{ts}] BLOCKED | IP={ip} | Rule={rule['id']} ({rule['name']}) | Path={path} | Payload={repr(payload[:300])}"
    logging.info(line)
    print(line)


class WAFHandler(http.server.BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def get_client_ip(self):
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            return self.rfile.read(length)
        return b""

    def get_parts(self, body):
        parts = []

        # check the URI
        parts.append(("URI", self.path))

        parsed = urllib.parse.urlparse(self.path)
        if parsed.query:
            parts.append(("QUERY", urllib.parse.unquote_plus(parsed.query)))

        # check some headers
        for h in ("User-Agent", "Referer", "Cookie"):
            val = self.headers.get(h, "")
            if val:
                parts.append((h, val))

        # check POST body
        if body:
            decoded = urllib.parse.unquote_plus(body.decode("utf-8", errors="replace"))
            parts.append(("BODY", decoded))

        return parts

    def block_request(self, rule, payload):
        write_log(self.get_client_ip(), rule, payload, self.path)
        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(BLOCK_HTML)))
        self.end_headers()
        self.wfile.write(BLOCK_HTML)

    def forward_request(self, body):
        url = TARGET + self.path

        headers = {}
        for key, val in self.headers.items():
            if key.lower() in ("host", "content-length"):
                continue
            headers[key] = val
        headers["Host"] = "localhost:8080"

        req = urllib.request.Request(url, data=body if body else None, headers=headers, method=self.command)

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp_body = resp.read()
                self.send_response(resp.status)
                for key, val in resp.headers.items():
                    if key.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(key, val)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)

        except urllib.error.HTTPError as e:
            self.send_response(e.code)
            self.end_headers()
            self.wfile.write(e.read())

        except Exception as e:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"502 error: {e}".encode())

    def handle_request(self):
        body = self.read_body()
        for label, value in self.get_parts(body):
            matched_rule = check_request(value)
            if matched_rule:
                self.block_request(matched_rule, value)
                return
        self.forward_request(body)

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def do_PUT(self):
        self.handle_request()

    def do_DELETE(self):
        self.handle_request()

    def do_HEAD(self):
        self.handle_request()


if __name__ == "__main__":
    print(f"WAF running on port {WAF_PORT}")
    print(f"Forwarding to {TARGET}")
    print(f"Logs saved to {LOG_FILE}")
    print("Press Ctrl+C to stop")

    server = http.server.HTTPServer((WAF_HOST, WAF_PORT), WAFHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("WAF stopped.")
