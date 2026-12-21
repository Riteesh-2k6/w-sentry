"""Virtual CoAP device: an aiocoap server exposing an observable sensor resource on
UDP 5683. The resource value drifts with seeded noise and notifies observers each tick, so
a client that registers an observe receives periodic server-pushed updates (the CoAP
traffic pattern the detector should learn as benign). Plain GETs are also served.

Every value change and observer notification is one JSON line on stdout (ground truth,
ADR-003). Deterministic from SEED; packet timing varies with the host.
"""
import asyncio
import json
import os
import random
import time

import aiocoap
import aiocoap.resource as resource

DEVICE_ID = os.environ.get("DEVICE_ID", "coap-sensor-01")
PORT = int(os.environ.get("COAP_PORT", "5683"))
TICK_S = float(os.environ.get("TICK_S", "2.0"))
SEED = int(os.environ.get("SEED", "1"))
DURATION = float(os.environ.get("DURATION_S", "0"))

rng = random.Random(SEED)


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)  # one write per line: two threads (paho) or processes must not interleave events


class SensorResource(resource.ObservableResource):
    """Observable temperature resource; notifies observers on each tick."""

    def __init__(self):
        super().__init__()
        self.temp = 21.0 + rng.uniform(-2, 2)
        self.seq = 0
        asyncio.ensure_future(self._drift())

    async def _drift(self):
        t0 = time.time()
        while not DURATION or time.time() - t0 < DURATION:
            await asyncio.sleep(TICK_S)
            self.temp += rng.gauss(0, 0.1)
            self.seq += 1
            log("value_update", seq=self.seq, temp_c=round(self.temp, 2))
            self.updated_state()  # push to all observers

    async def render_get(self, request):
        obs = request.opt.observe is not None
        log("get", seq=self.seq, observe=obs)
        payload = json.dumps({"seq": self.seq, "temp_c": round(self.temp, 2), "ts": time.time()})
        return aiocoap.Message(payload=payload.encode())


async def main():
    root = resource.Site()
    root.add_resource(["sensor", "temp"], SensorResource())
    log("start", port=PORT, seed=SEED, resource="/sensor/temp")
    await aiocoap.Context.create_server_context(root, bind=("0.0.0.0", PORT))
    await asyncio.get_running_loop().create_future()  # run until stopped


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
