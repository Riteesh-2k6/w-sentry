"""Virtual door and motion sensor: MQTT events and health reports; rarely uploads its stored event log.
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

DEVICE_ID = os.environ.get("DEVICE_ID", "door-sensor-01")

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
DOOR_MEAN = float(os.environ.get("DOOR_MEAN_S", "240"))
MOTION_MEAN = float(os.environ.get("MOTION_MEAN_S", "150"))
HEALTH_S = float(os.environ.get("HEALTH_S", "300"))
PREFIX = f"home/{DEVICE_ID}"
SUBSCRIBE, on_message = None, None
SET_UP = None
files = Cloud(FILE_PORT)


def door(r):
    open_s = r.uniform(60, 300) if r.random() < 0.1 else r.uniform(3, 40)
    return open_s, [(0, partial(publish, "door", state="open")), (open_s, partial(publish, "door", state="closed"))]


def motion(r):
    hold = r.uniform(20, 90)
    return hold, [(0, partial(publish, "motion", motion=True)), (hold, partial(publish, "motion", motion=False))]


def health(r):
    return 0, [(0, partial(publish, "health", battery_pct=r.randint(90, 100), rssi=r.randint(-72, -48),
                           temp_c=round(r.uniform(17, 24), 1), fw="1.4.2"))]


def log_upload(r):
    length, total = r.uniform(12, 25), r.randint(40_000, 120_000)
    n = int(length)
    return length, [(i, partial(files.request, "/events", r.randbytes(total // n), 40)) for i in range(n)]


SET_UP = start_mqtt

if __name__ == "__main__":
    run([activity("door", door, at_random(DOOR_MEAN, 20), (20, DOOR_MEAN)),
         activity("motion", motion, at_random(MOTION_MEAN, 15), (15, MOTION_MEAN)),
         activity("health", health, around(HEALTH_S, 30), (5, HEALTH_S)),
         activity("log_upload", log_upload, rare=True)],
        keepalive_s=KEEPALIVE, door_mean_s=DOOR_MEAN, motion_mean_s=MOTION_MEAN, health_s=HEALTH_S)
