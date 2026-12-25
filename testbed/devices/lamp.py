"""Virtual smart lamp: MQTT commands and state; rarely downloads new firmware over HTTP.
Description: phase6-devices.md. All randomness from SEED; one JSON line per event.
"""
import heapq
import http.client
import json
import math
import os
import random
import signal
import sys
import time
from functools import partial

DEVICE_ID = os.environ.get("DEVICE_ID", "lamp-01")

BROKER = os.environ.get("BROKER_HOST", "10.10.2.10")
PORT = int(os.environ.get("BROKER_PORT", "1883"))
CLOUD = os.environ.get("CLOUD_HOST", "10.10.2.50")
API_PORT, FILE_PORT = 8080, 8081                  # shared with cloud_stub.py
SEED = int(os.environ.get("SEED", "1"))
RARE_AT = float(os.environ.get("RARE_AT_S", "600"))
DRY = os.environ.get("DRY_RUN") == "1"
DURATION = float(os.environ.get("DURATION_S") or 0) or (1800.0 if DRY else math.inf)

sim_t = 0.0             # schedule time of the current step, the clock of a dry run
START_TS = time.time()
open_activities = []
mq = None


def log(event, **kw):
    ts = START_TS + sim_t if DRY else time.time()
    print(json.dumps({"ts": ts, "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


def begin(kind, rare):
    open_activities.append((kind, rare))
    log("activity_start", kind=kind, rare=rare)


def end(kind, rare):
    open_activities.remove((kind, rare))
    log("activity_stop", kind=kind, rare=rare)


def around(period, jitter):
    return lambda r: r.uniform(period - jitter, period + jitter)


def at_random(mean, least):
    return lambda r: least + r.expovariate(1.0) * max(0.0, mean - least)


def activity(kind, plan, gap=None, first=None, rare=False):
    """Stream of (time, is_network_step, function). plan(rng) -> (length_s, [(offset_s, function)])."""
    r = random.Random(f"{SEED}:{kind}")
    t = RARE_AT if rare else r.uniform(*first)
    while t < DURATION:
        length, steps = plan(r)
        if rare or t + length < DURATION:
            yield t, False, partial(begin, kind, rare)
            for offset, fn in steps:
                yield t + offset, True, fn
            yield t + length, False, partial(end, kind, rare)
        if rare:
            return
        t += length + gap(r)


def run(streams, **params):
    global sim_t, mq
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log("start", seed=SEED, rare_at_s=RARE_AT, duration_s=None if math.isinf(DURATION) else DURATION,
        dry_run=DRY, broker=BROKER, broker_port=PORT, cloud=CLOUD, api_port=API_PORT, file_port=FILE_PORT, **params)
    try:
        if not DRY and SET_UP:
            mq = SET_UP()
        t0 = time.monotonic()
        for t, network, fn in heapq.merge(*streams, key=lambda s: s[0]):
            sim_t = t
            if DRY:
                if not network:
                    fn()
                continue
            wait = t0 + t - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            elif network and wait < -3:       # server was slow or away: drop, do not burst
                continue
            fn()
        if not DRY and not math.isinf(DURATION):
            time.sleep(max(0.0, t0 + DURATION - time.monotonic()))
    except KeyboardInterrupt:
        pass
    finally:
        for kind, rare in list(open_activities):
            log("activity_stop", kind=kind, rare=rare, interrupted=True)
        log("stop")
        if mq:
            mq.disconnect()
            mq.loop_stop()


class Cloud:
    """One long-lived HTTP connection to cloud_stub.py; it reconnects on the next request after a failure."""

    def __init__(self, port):
        self.conn = http.client.HTTPConnection(CLOUD, port, timeout=3)

    def request(self, path, body=None, reply=0):
        try:
            self.conn.request("POST" if body else "GET", path, body, {"X-Reply-Bytes": str(reply)})
            self.conn.getresponse().read()
        except (OSError, http.client.HTTPException) as e:
            self.conn.close()
            log("send_failed", path=path, error=type(e).__name__)


def start_mqtt():
    """Connects in paho's own thread, which keeps retrying until the broker is up and after a drop."""
    import paho.mqtt.client as mqtt

    def on_connect(client, *_):
        log("connected", broker=BROKER)
        if SUBSCRIBE:
            client.subscribe(SUBSCRIBE, qos=0)

    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID, clean_session=True)
    c.on_connect = on_connect
    c.on_disconnect = lambda *_: log("disconnected")
    c.on_message = on_message
    c.reconnect_delay_set(1, 4)
    c.connect_async(BROKER, PORT, keepalive=KEEPALIVE)
    c.loop_start()
    return c


def publish(topic, **payload):
    mq.publish(f"{PREFIX}/{topic}", json.dumps({**payload, "ts": time.time()}), qos=0)
KEEPALIVE = int(os.environ.get("KEEPALIVE_S", "15"))
COMMAND_MEAN = float(os.environ.get("COMMAND_MEAN_S", "180"))
DIMMING_MEAN = float(os.environ.get("DIMMING_MEAN_S", "600"))
STATUS_S = float(os.environ.get("STATUS_S", "120"))
PREFIX = f"home/{DEVICE_ID}"
SUBSCRIBE = f"{PREFIX}/set"
files = Cloud(FILE_PORT)
state = {"on": False, "brightness": 80, "color_temp_k": 2700}


def on_message(client, _u, msg):
    try:
        cmd = json.loads(msg.payload.decode())
        state.update({k: type(state[k])(cmd[k]) for k in state if k in cmd})
    except (ValueError, TypeError, UnicodeDecodeError):
        log("cmd_malformed", bytes=len(msg.payload))
        return
    publish("state", **state)


def command(r):
    change = r.choice([{"on": True}, {"on": False}, {"brightness": r.randint(10, 100)},
                       {"color_temp_k": r.choice([2200, 2700, 4000, 6500])}])
    return 0.5, [(0, partial(publish, "set", **change))]


def dimming(r):
    at, level, steps = 0.0, r.randint(10, 100), []
    for _ in range(r.randint(4, 12)):
        steps.append((at, partial(publish, "set", brightness=level)))
        at += r.uniform(0.2, 0.6)
        level = min(100, max(1, level + r.randint(-12, 12)))
    return at, steps


def report(rssi):
    publish("status", rssi=rssi, uptime_s=int(time.time() - START_TS), **state)


def status(r):
    return 0, [(0, partial(report, r.randint(-70, -45)))]


def firmware_update(r):
    length, total = r.uniform(12, 25), r.randint(350_000, 700_000)
    n = int(length)
    steps = [(0, partial(files.request, "/firmware/check", None, 300))]
    steps += [(i, partial(files.request, "/firmware/image", None, total // (n - 1))) for i in range(1, n)]
    return length, steps


SET_UP = start_mqtt

if __name__ == "__main__":
    run([activity("command", command, at_random(COMMAND_MEAN, 10), (10, COMMAND_MEAN)),
         activity("dimming", dimming, at_random(DIMMING_MEAN, 60), (60, DIMMING_MEAN)),
         activity("status", status, around(STATUS_S, 10), (3, STATUS_S)),
         activity("firmware_update", firmware_update, rare=True)],
        keepalive_s=KEEPALIVE, command_mean_s=COMMAND_MEAN, dimming_mean_s=DIMMING_MEAN, status_s=STATUS_S)
