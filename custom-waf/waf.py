import http.server
import urllib.request
import urllib.parse
import urllib.error
import logging
import os
from datetime import datetime, timezone
from rules import inspect

WAF_HOST   = "0.0.0.0"
WAF_PORT   = 9000
TARGET_URL = "http://localhost:8080"
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
LOG_FILE   = os.path.join(BASE_DIR, "waf.log")
BLOCK_PAGE = os.path.join(BASE_DIR, "block_page.html")

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(message)s",
    encoding="utf-8",
)

with open(BLOCK_PAGE, "rb") as fh:
    BLOCK_HTML = fh.read()


def log_block(client_ip: str, rule: dict, payload: str, path: str) -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = (
        f"[{timestamp}] BLOCKED | "
        f"IP={client_ip} | "
        f"Rule={rule['id']} ({rule['name']}) | "
        f"Path={path} | "
        f"Payload={repr(payload[:300])}"
    )
    logging.info(entry)
    print(entry)


class WAFHandler(http.server.BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass

    def _client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            return self.rfile.read(length)
        return b""

    def _parts(self, body: bytes) -> list[tuple[str, str]]:
        parts = []
        parts.append(("URI", self.path))

        parsed = urllib.parse.urlparse(self.path)
        if parsed.query:
            parts.append(("QUERY", urllib.parse.unquote_plus(parsed.query)))

        for header in ("User-Agent", "Referer", "Cookie", "X-Forwarded-For"):
            value = self.headers.get(header, "")
            if value:
                parts.append((f"HEADER:{header}", value))

        if body:
            decoded = urllib.parse.unquote_plus(
                body.decode("utf-8", errors="replace")
            )
            parts.append(("BODY", decoded))

        return parts

    def _block(self, rule: dict, payload: str) -> None:
        log_block(self._client_ip(), rule, payload, self.path)
        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(BLOCK_HTML)))
        self.send_header("X-WAF-Rule", rule["id"])
        self.end_headers()
        self.wfile.write(BLOCK_HTML)

    def _forward(self, body: bytes) -> None:
        target = TARGET_URL + self.path
        headers = {}
        for key, val in self.headers.items():
            if key.lower() == "host":
                continue
            headers[key] = val
        headers["Host"] = urllib.parse.urlparse(TARGET_URL).netloc

        req = urllib.request.Request(
            target,
            data=body if body else None,
            headers=headers,
            method=self.command,
        )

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

        except urllib.error.HTTPError as exc:
            body_err = exc.read()
            self.send_response(exc.code)
            self.end_headers()
            self.wfile.write(body_err)

        except Exception as exc:
            self.send_response(502)
            self.end_headers()
            self.wfile.write(f"502 Bad Gateway: {exc}".encode())

    def _handle(self) -> None:
        body = self._read_body()
        for label, value in self._parts(body):
            rule = inspect(value)
            if rule:
                self._block(rule, value)
                return
        self._forward(body)

    def do_GET(self):    self._handle()
    def do_POST(self):   self._handle()
    def do_PUT(self):    self._handle()
    def do_DELETE(self): self._handle()
    def do_HEAD(self):   self._handle()


if __name__ == "__main__":
    print(f"[WAF] Starting on http://{WAF_HOST}:{WAF_PORT}")
    print(f"[WAF] Forwarding clean traffic → {TARGET_URL}")
    print(f"[WAF] Log file → {LOG_FILE}")
    print(f"[WAF] Press Ctrl+C to stop\n")

    server = http.server.HTTPServer((WAF_HOST, WAF_PORT), WAFHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[WAF] Stopped.")
