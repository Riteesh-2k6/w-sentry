"""Virtual MQTT smart plug.

Publishes its on/off state periodically and subscribes to a command topic; when it
receives a command it switches state and publishes an acknowledgement. Behaviour profile:
periodic state reports with jitter, autonomous toggles (someone using the plug), and
occasional disconnect/reconnect cycles. Every event is one JSON line on stdout, which is
the ground truth for what the device did (ADR-003).

A companion is not needed: a second plug instance publishes commands to this one's command
topic, or the scenario's command rate drives it. Here the plug also self-commands at
P_SELFCMD so a single-plug scenario still produces command/response traffic. All randomness
comes from SEED so the same configuration replays the same behaviour (packet timing still
varies with the host, which is why the PCAP, not the config, is the dataset).
"""
import json
import os
import random
import sys
import time

import paho.mqtt.client as mqtt

DEVICE_ID = os.environ.get("DEVICE_ID", "smart-plug-01")
BROKER = os.environ.get("BROKER_HOST", "10.10.2.10")
PORT = int(os.environ.get("BROKER_PORT", "1883"))
PREFIX = os.environ.get("TOPIC_PREFIX", "home") + f"/{DEVICE_ID}"
STATE_TOPIC = PREFIX + "/state"
CMD_TOPIC = PREFIX + "/cmd"
ACK_TOPIC = PREFIX + "/ack"
PERIOD = float(os.environ.get("PERIOD_S", "3.0"))        # base state-report period
JITTER = float(os.environ.get("JITTER", "0.3"))          # fraction of PERIOD
P_SELFCMD = float(os.environ.get("P_SELFCMD", "0.15"))   # chance per report to issue a command
P_RECONNECT = float(os.environ.get("P_RECONNECT", "0.01"))
GAP_LO, GAP_HI = (float(x) for x in os.environ.get("RECONNECT_GAP_S", "1-5").split("-"))  # P_RECONNECT=1 and a short gap = one session per report
DURATION = float(os.environ.get("DURATION_S", "0"))      # 0 = run until stopped
SEED = int(os.environ.get("SEED", "1"))

rng = random.Random(SEED)
state = {"on": False}


def log(event, **kw):
    rec = {"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}
    print(json.dumps(rec) + "\n", end="", flush=True)  # one write per line: two threads (paho) or processes must not interleave events


def on_message(client, _u, msg):
    # A command arrived: apply it and acknowledge. This is the response half of the
    # command/response exchange the detector should see as a benign control flow.
    try:
        cmd = json.loads(msg.payload.decode())
    except (ValueError, UnicodeDecodeError):
        log("cmd_malformed", bytes=len(msg.payload))
        return
    want = bool(cmd.get("on", not state["on"]))
    state["on"] = want
    log("cmd_applied", on=want, req_id=cmd.get("req_id"))
    client.publish(ACK_TOPIC, json.dumps({"on": want, "req_id": cmd.get("req_id")}), qos=0)


def connect():
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID, clean_session=True)
    c.on_connect = lambda cl, *_: (log("connected", broker=BROKER), cl.subscribe(CMD_TOPIC, qos=0))
    c.on_disconnect = lambda *_: log("disconnected")
    c.on_message = on_message
    while True:
        try:
            c.connect(BROKER, PORT, keepalive=30)
            c.loop_start()
            return c
        except OSError as e:  # broker not up yet: real devices retry with backoff
            log("connect_failed", error=str(e))
            time.sleep(2)


def main():
    log("start", period_s=PERIOD, jitter=JITTER, seed=SEED, state_topic=STATE_TOPIC, cmd_topic=CMD_TOPIC)
    client = connect()
    t0 = time.time()
    seq = 0
    while not DURATION or time.time() - t0 < DURATION:
        client.publish(STATE_TOPIC, json.dumps({"seq": seq, "on": state["on"], "ts": time.time()}), qos=0)
        log("state_report", seq=seq, on=state["on"])
        seq += 1
        if rng.random() < P_SELFCMD:
            req_id = seq * 1000 + rng.randint(0, 999)
            want = not state["on"]
            client.publish(CMD_TOPIC, json.dumps({"on": want, "req_id": req_id}), qos=0)
            log("cmd_sent", req_id=req_id, on=want)
        if rng.random() < P_RECONNECT:
            log("reconnect_begin")
            client.loop_stop(); client.disconnect()
            time.sleep(rng.uniform(GAP_LO, GAP_HI))
            client = connect()
            log("reconnect_end")
        time.sleep(max(0.05, rng.gauss(PERIOD, PERIOD * JITTER)))
    client.loop_stop(); client.disconnect()
    log("stop", reports=seq)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
