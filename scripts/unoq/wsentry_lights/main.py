"""W-SENTRY lights (Route B): mirror the detector's state onto the UNO Q LED matrix and read the D2 button.

Runs inside the App Lab Python container, which has Bridge access without root. It polls the
detector's /api/status on the host and calls the sketch's wsentry_show / wsentry_presses.
Installed by scripts/unoq/install_lights_app.sh. With this app running, start the detector
WITHOUT --lights bridge, or two button readers would cancel each press."""
import json
import socket
import struct
import time
import urllib.request

from arduino.app_utils import App, Bridge


def host_gateway():
    """The container's default gateway is the board's own Linux side, where the detector listens."""
    try:
        with open("/proc/net/route") as f:
            for line in f.read().splitlines()[1:]:
                p = line.split()
                if len(p) > 2 and p[1] == "00000000":
                    return socket.inet_ntoa(struct.pack("<I", int(p[2], 16)))
    except OSError:
        pass
    return None


gw = host_gateway()
BASES = [b for b in (f"http://{gw}:8000" if gw else None, "http://127.0.0.1:8000", "http://172.17.0.1:8000") if b]
good = None        # last base that answered, tried first
presses = None
print(f"[wsentry-lights] detector candidates: {BASES}")


def api(path, body=None):
    global good
    for base in ([good] if good else []) + [b for b in BASES if b != good]:
        try:
            data = json.dumps(body).encode() if body is not None else None
            req = urllib.request.Request(base + path, data, {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=0.5) as r:
                out = json.loads(r.read())
            if good != base:
                print(f"[wsentry-lights] detector found at {base}")
            good = base
            return out
        except Exception:
            continue
    return None


def loop():
    global presses
    s = api("/api/status")
    frame = s.get("lights", [3, 0, 0]) if s else [3, 0, 0]       # no detector -> show OFF
    Bridge.call("wsentry_show", *frame)
    n = Bridge.call("wsentry_presses")
    if s and presses is not None and isinstance(n, int) and n > presses:
        api("/api/protection", {"on": not s.get("protection", True)})
        print(f"[wsentry-lights] button -> protection {'OFF' if s.get('protection', True) else 'ON'}")
    if isinstance(n, int):
        presses = n
    time.sleep(0.25)


App.run(user_loop=loop)
