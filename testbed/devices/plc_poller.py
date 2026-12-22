"""Modbus TCP poller: the SCADA side that reads the PLC's registers and occasionally writes
a setpoint. Without a poller the PLC server is silent, so this container is what produces
the Modbus request/response flows (port 502) the capture needs.

Reads holding registers 0..3 every PERIOD seconds; with probability P_WRITE it writes a new
setpoint to register 2. Each poll and each write is one JSON line on stdout (ground truth,
ADR-003). Deterministic from SEED. Uses the pymodbus synchronous client for simplicity; the
server is async.
"""
import json
import os
import random
import time

from pymodbus.client import ModbusTcpClient

DEVICE_ID = os.environ.get("DEVICE_ID", "plc-poller-01")
TARGET = os.environ.get("PLC_HOST", "10.10.1.21")
PORT = int(os.environ.get("MODBUS_PORT", "502"))
PERIOD = float(os.environ.get("PERIOD_S", "2.0"))
JITTER = float(os.environ.get("JITTER", "0.3"))
P_WRITE = float(os.environ.get("P_WRITE", "0.1"))
P_RECONNECT = float(os.environ.get("P_RECONNECT", "0"))  # chance per poll to close the TCP session (1 = connect per poll)
DURATION = float(os.environ.get("DURATION_S", "0"))
SEED = int(os.environ.get("SEED", "1"))

rng = random.Random(SEED)


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)  # one write per line: two threads (paho) or processes must not interleave events


def main():
    log("start", target=TARGET, port=PORT, seed=SEED)
    client = ModbusTcpClient(TARGET, port=PORT, timeout=3)
    t0 = time.time()
    seq = 0
    while not DURATION or time.time() - t0 < DURATION:
        if not client.connected and not client.connect():
            log("connect_failed", target=TARGET)
            time.sleep(2)
            continue
        rr = client.read_holding_registers(address=0, count=4, slave=1)
        if rr.isError():
            log("read_error", seq=seq, error=str(rr))
        else:
            log("poll", seq=seq, temp_x10=rr.registers[0], pres_x10=rr.registers[1],
                setpoint=rr.registers[2], cycle=rr.registers[3])
        if rng.random() < P_WRITE:
            setpoint = rng.randint(200, 280)
            wr = client.write_register(address=2, value=setpoint, slave=1)
            log("write" if not wr.isError() else "write_error", seq=seq, setpoint=setpoint)
        if P_RECONNECT and rng.random() < P_RECONNECT:  # default 0 draws nothing, so old seeds replay unchanged
            client.close()
        seq += 1
        time.sleep(max(0.1, rng.gauss(PERIOD, PERIOD * JITTER)))
    client.close()
    log("stop", polls=seq)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
