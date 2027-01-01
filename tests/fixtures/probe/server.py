"""Probe server on 127.0.0.1: serves index.html and answers the 7 probe requests."""

import http.server
import pathlib
import sys

PAGE = (pathlib.Path(__file__).parent / "index.html").read_bytes()


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, status, cache, body=b""):
        self.send_response(status)
        self.send_header("Cache-Control", cache)
        self.send_header("Content-Type", "text/html" if body is PAGE else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, "no-store", PAGE)
        elif self.path.startswith("/get/"):
            self.reply(200, "max-age=3600", b"probe " + self.path.encode())
        else:
            self.reply(200, "no-store", b"no-store")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.reply(204, "no-store")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
