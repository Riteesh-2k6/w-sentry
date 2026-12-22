"""Virtual MQTT temperature sensor.

Publishes JSON telemetry to <topic_prefix>/<device_id>/telemetry with a behavioural
profile: a base period with jitter, occasional idle stretches, and occasional
disconnect/reconnect cycles. Every behavioural event is logged as one JSON line on
stdout; the orchestrator keeps those lines as application logs, which are the ground
truth for what this device did (ADR-003).

All randomness comes from SEED so the same configuration replays the same behaviour
(packet timing still varies with the host, which is why the PCAP, not the config, is the
dataset).
"""
import json
import os
import random
import sys
import time

import paho.mqtt.client as mqtt

DEVICE_ID = os.environ.get("DEVICE_ID", "temp-sensor-01")
BROKER = os.environ.get("BROKER_HOST", "10.10.2.10")
PORT = int(os.environ.get("BROKER_PORT", "1883"))
TOPIC = os.environ.get("TOPIC_PREFIX", "home") + f"/{DEVICE_ID}/telemetry"
PERIOD = float(os.environ.get("PERIOD_S", "2.0"))        # base reporting period
JITTER = float(os.environ.get("JITTER", "0.3"))          # fraction of PERIOD
P_IDLE = float(os.environ.get("P_IDLE", "0.02"))         # chance per report of an idle stretch
IDLE_S = float(os.environ.get("IDLE_S", "15"))           # idle stretch length
P_RECONNECT = float(os.environ.get("P_RECONNECT", "0.01"))
GAP_LO, GAP_HI = (float(x) for x in os.environ.get("RECONNECT_GAP_S", "1-5").split("-"))  # P_RECONNECT=1 and a short gap = one session per report
DURATION = float(os.environ.get("DURATION_S", "0"))      # 0 = run until stopped
SEED = int(os.environ.get("SEED", "1"))

rng = random.Random(SEED)


def log(event, **kw):
    rec = {"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}
    print(json.dumps(rec) + "\n", end="", flush=True)  # one write per line: two threads (paho) or processes must not interleave events


def connect():
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID, clean_session=True)
    c.on_connect = lambda *_: log("connected", broker=BROKER)
    c.on_disconnect = lambda *_: log("disconnected")
    while True:
        try:
            c.connect(BROKER, PORT, keepalive=30)
            c.loop_start()
            return c
        except OSError as e:  # broker not up yet: real devices retry with backoff
            log("connect_failed", error=str(e))
            time.sleep(2)


def main():
    log("start", period_s=PERIOD, jitter=JITTER, seed=SEED, topic=TOPIC)
    client = connect()
    t0 = time.time()
    temp = 21.0 + rng.uniform(-2, 2)
    seq = 0
    while not DURATION or time.time() - t0 < DURATION:
        temp += rng.gauss(0, 0.05)
        payload = {"seq": seq, "temp_c": round(temp, 2), "batt": 100 - seq // 50, "ts": time.time()}
        client.publish(TOPIC, json.dumps(payload), qos=0)
        log("publish", seq=seq, bytes=len(json.dumps(payload)))
        seq += 1
        r = rng.random()
        if r < P_RECONNECT:
            log("reconnect_begin")
            client.loop_stop(); client.disconnect()
            time.sleep(rng.uniform(GAP_LO, GAP_HI))
            client = connect()
            log("reconnect_end")
        elif r < P_RECONNECT + P_IDLE:
            log("idle_begin", seconds=IDLE_S)
            time.sleep(IDLE_S)
            log("idle_end")
        time.sleep(max(0.05, rng.gauss(PERIOD, PERIOD * JITTER)))
    client.loop_stop(); client.disconnect()
    log("stop", published=seq)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
