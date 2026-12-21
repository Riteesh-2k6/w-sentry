"""Virtual PLC: a Modbus TCP server (pymodbus) with holding registers that drift over time.

Holding registers model a small process: register 0 a temperature (x10, so 235 = 23.5 C),
register 1 a pressure (x10), register 2 a setpoint a client may write, register 3 a cycle
counter. A background task nudges the process registers each tick with seeded noise so a
poller sees changing values. Every write a client makes is logged as one JSON line on
stdout (ground truth, ADR-003); reads are not logged here because the poller logs them.

The device listens on 0.0.0.0:502. Its behaviour (the register walk) is deterministic from
SEED; packet timing varies with the host, so the PCAP is the dataset, not this file.
"""
import asyncio
import json
import os
import random
import time

from pymodbus.datastore import (ModbusSequentialDataBlock, ModbusServerContext,
                                ModbusSlaveContext)
from pymodbus.server import StartAsyncTcpServer

DEVICE_ID = os.environ.get("DEVICE_ID", "plc-01")
PORT = int(os.environ.get("MODBUS_PORT", "502"))
TICK_S = float(os.environ.get("TICK_S", "1.0"))
SEED = int(os.environ.get("SEED", "1"))
DURATION = float(os.environ.get("DURATION_S", "0"))

rng = random.Random(SEED)


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)  # one write per line: two threads (paho) or processes must not interleave events


class LoggingSlaveContext(ModbusSlaveContext):
    """Slave context that logs client register writes (ground truth) but not the server's own
    process drift. Both go through setValues with the same (wire) addressing, so the poller
    reads exactly what drift wrote; an internal flag suppresses logging for drift writes.
    Single-threaded asyncio, so the flag needs no lock."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self._internal = False

    def setValues(self, fc, address, values):  # noqa: N802 (pymodbus API name)
        super().setValues(fc, address, values)
        if not self._internal:
            log("register_write", address=address, values=list(values))


async def walk(ctx):
    # Drift the process registers so a poller reads changing values; register 2 (setpoint) is
    # left for clients to write, register 3 counts cycles. Writes go through the context (same
    # addressing as client reads) with the internal flag set so drift is not logged as a write.
    temp, pres = 235, 101
    cycle = 0
    t0 = time.time()
    while not DURATION or time.time() - t0 < DURATION:
        temp = max(150, min(350, temp + rng.randint(-2, 2)))
        pres = max(90, min(120, pres + rng.randint(-1, 1)))
        cycle += 1
        ctx._internal = True
        ctx.setValues(16, 0, [temp, pres])        # fc 16 = write holding registers
        ctx.setValues(16, 3, [cycle & 0xFFFF])
        ctx._internal = False
        await asyncio.sleep(TICK_S)


async def main():
    block = ModbusSequentialDataBlock(0, [0] * 8)  # holding registers, wire addresses 0..7
    store = LoggingSlaveContext(hr=block)
    context = ModbusServerContext(slaves=store, single=True)
    log("start", port=PORT, seed=SEED, registers=8)
    asyncio.create_task(walk(store))
    await StartAsyncTcpServer(context=context, address=("0.0.0.0", PORT))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
