"""Upstream sink of the camera's upload (Phase 4): accepts TCP connections, reads and discards,
logs one JSON line when a connection opens and one with its byte count when it closes. Stdlib only.
"""
import json
import os
import socketserver
import time

DEVICE_ID = os.environ.get("DEVICE_ID", "media-sink-01")
PORT = int(os.environ.get("SINK_PORT", "9000"))


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        peer, n = self.client_address[0], 0
        log("accepted", peer=peer)
        try:
            while data := self.request.recv(65536):
                n += len(data)
        finally:
            log("closed", peer=peer, bytes=n)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False  # server_close() waits for open connections, so their byte counts are logged


if __name__ == "__main__":
    log("start", port=PORT)
    with Server(("0.0.0.0", PORT), Sink) as srv:
        srv.serve_forever()
