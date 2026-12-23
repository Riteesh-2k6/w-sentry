"""Virtual MQTT thermostat (Phase 4 unseen device): a report about once a minute, now and then a setpoint
command it answers, only MQTT keepalives in between. Behaviour: docs/dataset-documentation/phase4-devices.md.
It only uses topics under home/<its client id>/, the broker's anonymous ACL. All randomness from SEED;
one JSON line per event (ADR-003).
"""
import json
import os
import random
import sys
import time

DEVICE_ID = os.environ.get("DEVICE_ID", "thermostat-01")
BROKER = os.environ.get("BROKER_HOST", "10.10.2.10")
PORT = int(os.environ.get("BROKER_PORT", "1883"))
PREFIX = f"home/{DEVICE_ID}"
SET_TOPIC, ACK_TOPIC = f"{PREFIX}/set", f"{PREFIX}/ack"
PERIOD = float(os.environ.get("PERIOD_S", "60"))
JITTER = float(os.environ.get("JITTER", "0.1"))
P_SETPOINT = float(os.environ.get("P_SETPOINT", "0.2"))           # chance per report that a command is issued
TOPIC_CHANGE_S = float(os.environ.get("TOPIC_CHANGE_S") or 0)     # 0 = never; after it reports go to .../zone2/report
KEEPALIVE = int(os.environ.get("KEEPALIVE_S", "30"))
DURATION = float(os.environ.get("DURATION_S", "0"))
SEED = int(os.environ.get("SEED", "1"))

rng = random.Random(SEED)
state = {"setpoint_c": 21.0}


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)


def on_message(client, _u, msg):
    try:
        cmd = json.loads(msg.payload.decode())
        state["setpoint_c"] = float(cmd["setpoint_c"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        log("cmd_malformed", bytes=len(msg.payload))
        return
    log("cmd_applied", setpoint_c=state["setpoint_c"], req_id=cmd.get("req_id"))
    client.publish(ACK_TOPIC, json.dumps({"setpoint_c": state["setpoint_c"], "req_id": cmd.get("req_id")}), qos=0)


def connect():
    import paho.mqtt.client as mqtt

    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID, clean_session=True)
    c.on_connect = lambda cl, *_: (log("connected", broker=BROKER), cl.subscribe(SET_TOPIC, qos=0))
    c.on_disconnect = lambda *_: log("disconnected")
    c.on_message = on_message
    while True:
        try:
            c.connect(BROKER, PORT, keepalive=KEEPALIVE)
            c.loop_start()
            return c
        except OSError as e:
            log("connect_failed", error=str(e))
            time.sleep(2)


def main():
    log("start", seed=SEED, period_s=PERIOD, p_setpoint=P_SETPOINT, topic_change_s=TOPIC_CHANGE_S)
    client = connect()
    t0 = time.time()
    temp = 20.0 + rng.uniform(-1.5, 1.5)
    seq, topic = 0, f"{PREFIX}/report"
    while not DURATION or time.time() - t0 < DURATION:
        if TOPIC_CHANGE_S and time.time() - t0 >= TOPIC_CHANGE_S and "zone2" not in topic:
            topic = f"{PREFIX}/zone2/report"
            log("topic_change", topic=topic)
        temp += 0.2 * (state["setpoint_c"] - temp) + rng.gauss(0, 0.05)
        client.publish(topic, json.dumps({"seq": seq, "temp_c": round(temp, 2), "setpoint_c": state["setpoint_c"],
                                          "heating": temp < state["setpoint_c"], "ts": time.time()}), qos=0)
        log("report", seq=seq, topic=topic)
        seq += 1
        pause = max(1.0, rng.gauss(PERIOD, PERIOD * JITTER))
        if rng.random() < P_SETPOINT:  # someone changes the setpoint, at some moment between two reports
            wait = rng.uniform(0.1, 0.9) * pause
            time.sleep(wait)
            pause -= wait
            want, req_id = rng.choice([18.0, 19.0, 20.0, 21.0, 22.0]), rng.randrange(10**6)
            client.publish(SET_TOPIC, json.dumps({"setpoint_c": want, "req_id": req_id}), qos=0)
            log("cmd_sent", setpoint_c=want, req_id=req_id)
        time.sleep(pause)
    client.loop_stop(); client.disconnect()
    log("stop", reports=seq)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
