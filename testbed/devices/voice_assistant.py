"""Virtual voice assistant: HTTP keepalive, spoken requests, music, sync; rarely downloads a software component.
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

DEVICE_ID = os.environ.get("DEVICE_ID", "voice-assistant-01")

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
PING_S = float(os.environ.get("PING_S", "15"))
REQUEST_MEAN = float(os.environ.get("REQUEST_MEAN_S", "150"))
MUSIC_MEAN = float(os.environ.get("MUSIC_MEAN_S", "600"))
SYNC_MEAN = float(os.environ.get("SYNC_MEAN_S", "180"))
CHUNK_S = 0.2
SET_UP = None
api, voice, files = Cloud(API_PORT), Cloud(FILE_PORT), Cloud(FILE_PORT)
streaming = False       # a spoken request is being sent on the voice connection


def voice_failed(e):
    global streaming
    streaming = False
    voice.conn.close()
    log("send_failed", path="/voice", error=type(e).__name__)


def voice_open(reply):
    global streaming
    if streaming:                       # the last request was never finished
        voice.conn.close()
    try:
        voice.conn.putrequest("POST", "/voice")
        voice.conn.putheader("Transfer-Encoding", "chunked")
        voice.conn.putheader("X-Reply-Bytes", str(reply))
        voice.conn.endheaders()
        streaming = True
    except (OSError, http.client.HTTPException) as e:
        voice_failed(e)


def voice_chunk(data):
    if streaming:
        try:
            voice.conn.send(b"%x\r\n%s\r\n" % (len(data), data))
        except (OSError, http.client.HTTPException) as e:
            voice_failed(e)


def voice_answer():
    global streaming
    if streaming:
        try:
            voice.conn.send(b"0\r\n\r\n")
            voice.conn.getresponse().read()
            streaming = False
        except (OSError, http.client.HTTPException) as e:
            voice_failed(e)


def voice_request(r):
    chunks = r.randint(10, 30)                              # 2 to 6 s of speech
    think, answer_s = r.uniform(0.3, 1.0), r.uniform(2, 10)
    spoken = chunks * CHUNK_S
    steps = [(0, partial(voice_open, int(answer_s * 6000)))]
    steps += [((i + 1) * CHUNK_S, partial(voice_chunk, r.randbytes(int(32000 * CHUNK_S)))) for i in range(chunks)]
    steps.append((spoken + think, voice_answer))
    return spoken + think + answer_s, steps


def music(r):
    length = r.uniform(60, 240)
    return length, [(at, partial(files.request, "/music", None, 160_000)) for at in range(0, int(length), 10)]


def state_sync(r):
    return 0, [(0, partial(api.request, "/sync", r.randbytes(r.randint(500, 1500)), r.randint(1000, 4000)))]


def component_download(r):
    length, total = r.uniform(12, 25), r.randint(800_000, 2_500_000)
    n = int(length)
    return length, [(i, partial(files.request, "/component", None, total // n)) for i in range(n)]


def keepalive():
    r = random.Random(f"{SEED}:keepalive")
    t = 0.0
    while t < DURATION:
        yield t, True, partial(api.request, "/ping", r.randbytes(120), 120)
        t += r.uniform(PING_S - 1, PING_S + 1)


if __name__ == "__main__":
    run([keepalive(),
         activity("voice_request", voice_request, at_random(REQUEST_MEAN, 15), (15, REQUEST_MEAN)),
         activity("music", music, at_random(MUSIC_MEAN, 60), (60, MUSIC_MEAN)),
         activity("state_sync", state_sync, at_random(SYNC_MEAN, 30), (10, SYNC_MEAN)),
         activity("component_download", component_download, rare=True)],
        ping_s=PING_S, request_mean_s=REQUEST_MEAN, music_mean_s=MUSIC_MEAN, sync_mean_s=SYNC_MEAN)
