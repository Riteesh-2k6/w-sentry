"""Virtual energy meter: MQTT readings, HTTP interval summaries; rarely uploads its stored load profile.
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

DEVICE_ID = os.environ.get("DEVICE_ID", "energy-meter-01")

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
KEEPALIVE = int(os.environ.get("KEEPALIVE_S", "30"))
READING_S = float(os.environ.get("READING_S", "10"))
LOAD_MEAN = float(os.environ.get("LOAD_MEAN_S", "200"))
SUMMARY_S = float(os.environ.get("SUMMARY_S", "300"))
PREFIX = f"home/{DEVICE_ID}"
SUBSCRIBE, on_message = None, None
api, files = Cloud(API_PORT), Cloud(FILE_PORT)
meter = {"base_w": 250.0, "wh": 0.0}


def reading(watts, volts):
    meter["wh"] += watts * READING_S / 3600
    publish("reading", power_w=round(watts, 1), voltage_v=round(volts, 1), current_a=round(watts / volts, 3),
            total_wh=round(meter["wh"], 2))


def live_reading(r):
    return 0, [(0, partial(reading, meter["base_w"] + r.gauss(0, 8), r.gauss(230, 1.5)))]


def load_change(r):
    meter["base_w"] = r.choice([150, 250, 400, 900, 2000]) * r.uniform(0.8, 1.2)
    n = r.randint(3, 6)
    return n - 1, [(i, partial(reading, meter["base_w"] + r.gauss(0, 30), r.gauss(229, 2))) for i in range(n)]


def interval_summary(r):
    return 0, [(0, partial(api.request, "/summary", r.randbytes(r.randint(600, 900)), 60))]


def profile_upload(r):
    length, total = r.uniform(12, 25), r.randint(60_000, 160_000)
    n = int(length)
    return length, [(i, partial(files.request, "/profile", r.randbytes(total // n), 40)) for i in range(n)]


SET_UP = start_mqtt

if __name__ == "__main__":
    run([activity("live_reading", live_reading, around(READING_S, 0.5), (0, READING_S)),
         activity("load_change", load_change, at_random(LOAD_MEAN, 20), (20, LOAD_MEAN)),
         activity("interval_summary", interval_summary, around(SUMMARY_S, 5), (20, SUMMARY_S)),
         activity("profile_upload", profile_upload, rare=True)],
        keepalive_s=KEEPALIVE, reading_s=READING_S, load_mean_s=LOAD_MEAN, summary_s=SUMMARY_S)
