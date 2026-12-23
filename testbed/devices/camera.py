"""Virtual camera (Phase 4 unseen device): a steady upload of chunks over one long-lived TCP connection
to media_sink.py. The rate swings slowly around 1/PERIOD_S chunks per second; now and then the camera
reconnects. Behaviour: docs/dataset-documentation/phase4-devices.md. Standard library only; all
randomness from SEED; one JSON line per event (ADR-003).
"""
import json
import math
import os
import random
import socket
import sys
import time

DEVICE_ID = os.environ.get("DEVICE_ID", "camera-01")
SINK_HOST = os.environ.get("SINK_HOST", "10.10.2.42")
SINK_PORT = int(os.environ.get("SINK_PORT", "9000"))
CHUNK_BYTES = int(os.environ.get("CHUNK_BYTES", "4096"))
PERIOD = float(os.environ.get("PERIOD_S", "0.5"))             # mean seconds per chunk at the middle rate
SWING = float(os.environ.get("SWING", "0.5"))                 # rate swings by +- this fraction
SWING_PERIOD = float(os.environ.get("SWING_PERIOD_S", "180"))
P_RECONNECT = float(os.environ.get("P_RECONNECT", "0.004"))   # per chunk: about one reconnect in two minutes
GAP = tuple(float(x) for x in os.environ.get("RECONNECT_GAP_S", "1-4").split("-"))
DURATION = float(os.environ.get("DURATION_S", "0"))           # 0 = run until stopped
SEED = int(os.environ.get("SEED", "1"))

rng = random.Random(SEED)


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


def interval(t, r, phase):
    """Seconds to the next chunk at elapsed time t."""
    return PERIOD / (1 + SWING * math.sin(2 * math.pi * t / SWING_PERIOD + phase)) * max(0.5, r.gauss(1, 0.1))


def connect(patience=0):
    """patience: attempts that only wait for a sink that is not listening yet (container start)."""
    while True:
        try:
            s = socket.create_connection((SINK_HOST, SINK_PORT), timeout=10)
            log("connected", sink=SINK_HOST, port=SINK_PORT)
            return s
        except OSError as e:
            log("sink_wait" if patience > 0 else "connect_failed", error=str(e))
            patience -= 1
            time.sleep(0.5)


def main():
    phase = rng.uniform(0, 2 * math.pi)
    log("start", seed=SEED, chunk_bytes=CHUNK_BYTES, period_s=PERIOD, swing=SWING, swing_period_s=SWING_PERIOD)
    s = connect(patience=20)
    t0 = time.time()
    seq = 0
    while not DURATION or time.time() - t0 < DURATION:
        try:
            s.sendall(rng.randbytes(CHUNK_BYTES))
            log("chunk_sent", seq=seq, bytes=CHUNK_BYTES)
            seq += 1
            drop = rng.random() < P_RECONNECT
        except OSError as e:
            log("write_error", error=str(e))
            drop = True
        if drop:
            log("reconnect_begin")
            s.close()
            time.sleep(rng.uniform(*GAP))
            s = connect()
            log("reconnect_end")
        time.sleep(interval(time.time() - t0, rng, phase))
    s.close()
    log("stop", chunks=seq)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
