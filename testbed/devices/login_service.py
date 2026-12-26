"""Telnet-like login service of a virtual camera (COV-3, docs/coverage/plan.md): the victim of login_bruteforce.

Plain text over TCP, without Telnet's option negotiation. A wrong password is answered after FAIL_DELAY_S; after
MAX_TRIES of them the service closes the connection. After a right one it answers a few commands with filler. It runs
nothing it is sent. The account exists only in this testbed. Every login is logged with the peer's address and port, so
the attacker's log can be held against the victim's. Standard library only; one JSON line per event (ADR-003).
"""
import json
import os
import socketserver
import sys
import time

DEVICE_ID = os.environ.get("DEVICE_ID", "camera-01")
PORT = int(os.environ.get("LOGIN_PORT", "23"))
FAIL_DELAY_S = float(os.environ.get("LOGIN_FAIL_DELAY_S", "3"))
USER, PASSWORD = "operator", "iot-demo-login"                         # testbed only; login_user.py has the same pair
MAX_TRIES = 3
COMMANDS = {b"status": 180, b"config": 900, b"log": 3000}             # command -> bytes of the answer


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


class Login(socketserver.StreamRequestHandler):
    timeout = 60
    disable_nagle_algorithm = True

    def ask(self, prompt):
        """The client's next line, None once it has gone."""
        self.wfile.write(prompt)
        line = self.rfile.readline(256)
        return line.strip() if line.endswith(b"\n") else None

    def handle(self):
        who = {"peer": self.client_address[0], "port": self.client_address[1]}
        note = b""
        for n in range(1, MAX_TRIES + 1):
            if (user := self.ask(note + b"login: ")) is None or (password := self.ask(b"Password: ")) is None:
                return
            if (user, password) == (USER.encode(), PASSWORD.encode()):
                log("login_ok", **who, attempt=n)
                break
            time.sleep(FAIL_DELAY_S)
            log("login_refused", **who, attempt=n)
            note = b"Login incorrect\r\n"
        else:
            self.wfile.write(note)
            return
        answer = b""
        while (line := self.ask(answer + b"$ ")) not in (None, b"exit"):
            answer = b"." * COMMANDS.get(line, 20) + b"\r\n"


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128                                          # a burst of guesses must not lose connections

    def handle_error(self, request, client_address):
        log("dropped", peer=client_address[0], error=type(sys.exc_info()[1]).__name__)


if __name__ == "__main__":
    with Server(("0.0.0.0", PORT), Login) as server:
        log("login_service_start", port=PORT, fail_delay_s=FAIL_DELAY_S)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
