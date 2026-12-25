"""The servers the Phase 6 devices talk to: HTTP/1.1 on two ports. Every request is read and discarded and
answered with as many bytes as its X-Reply-Bytes header asks for. It starts nothing by itself.
Standard library only; one JSON line per event. Description: phase6-devices.md.
"""
import json
import os
import signal
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

DEVICE_ID = os.environ.get("DEVICE_ID", "cloud-01")
API_PORT, FILE_PORT = 8080, 8081                  # shared with the devices
MAX_BYTES = 4_000_000


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"                 # keeps the connection open
    disable_nagle_algorithm = True

    def drain(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            while n := int(self.rfile.readline(100).strip() or b"0", 16):
                if not 0 < n <= MAX_BYTES:
                    raise ValueError("bad chunk size")
                self.rfile.read(n + 2)
            self.rfile.readline(100)
        else:
            self.rfile.read(min(int(self.headers.get("Content-Length") or 0), MAX_BYTES))

    def do_POST(self):
        self.drain()
        n = max(0, min(int(self.headers.get("X-Reply-Bytes") or 0), MAX_BYTES))
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        self.wfile.write(os.urandom(n))           # filler; only the size matters

    do_GET = do_POST

    def log_message(self, *_):
        pass


class Server(socketserver.ThreadingTCPServer):    # not HTTPServer: that one looks up its own host name
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        log("dropped", peer=client_address[0], error=type(sys.exc_info()[1]).__name__)


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    servers = []
    for port in (API_PORT, FILE_PORT):
        while True:
            try:
                servers.append(Server(("0.0.0.0", port), Handler))
                break
            except OSError as e:
                log("listen_failed", port=port, error=str(e))
                time.sleep(2)
    log("start", api_port=API_PORT, file_port=FILE_PORT)
    try:
        threading.Thread(target=servers[0].serve_forever, daemon=True).start()
        servers[1].serve_forever()
    finally:
        for s in servers:
            s.server_close()
        log("stop")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
