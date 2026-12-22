"""CoAP client that drives traffic to the CoAP device: registers one long-lived observe on
/sensor/temp (receiving server-pushed notifications) and also issues periodic plain GETs.
Without a client the CoAP server is silent, so this container produces the CoAP flows
(UDP 5683) the capture needs.

Each GET response and each observe notification is one JSON line on stdout (ground truth,
ADR-003). Deterministic from SEED.
"""
import asyncio
import json
import os
import random
import time

import aiocoap

DEVICE_ID = os.environ.get("DEVICE_ID", "coap-client-01")
TARGET = os.environ.get("COAP_HOST", "10.10.1.31")
PORT = int(os.environ.get("COAP_PORT", "5683"))
PERIOD = float(os.environ.get("PERIOD_S", "3.0"))
JITTER = float(os.environ.get("JITTER", "0.3"))
DURATION = float(os.environ.get("DURATION_S", "0"))
SEED = int(os.environ.get("SEED", "1"))
FRESH = os.environ.get("FRESH", "") == "1"  # one client context (source port, so one flow) per GET

rng = random.Random(SEED)
URI = f"coap://{TARGET}:{PORT}/sensor/temp"


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)  # one write per line: two threads (paho) or processes must not interleave events


async def observe(ctx):
    # Long-lived observe: the server pushes notifications; log each one as it lands.
    while True:
        try:
            req = aiocoap.Message(code=aiocoap.GET, uri=URI, observe=0)
            pr = ctx.request(req)
            async for resp in pr.observation:
                log("notify", bytes=len(resp.payload))
        except Exception as e:  # observe can drop if the server restarts: re-register
            log("observe_error", error=str(e))
            await asyncio.sleep(2)


async def poll(ctx):
    t0 = time.time()
    seq = 0
    while not DURATION or time.time() - t0 < DURATION:
        try:
            c = await aiocoap.Context.create_client_context() if FRESH else ctx
            try:
                resp = await c.request(aiocoap.Message(code=aiocoap.GET, uri=URI)).response
            finally:
                if FRESH:
                    await c.shutdown()
            log("get_ok", seq=seq, bytes=len(resp.payload))
        except Exception as e:
            log("get_error", seq=seq, error=str(e))
        seq += 1
        await asyncio.sleep(max(0.1, rng.gauss(PERIOD, PERIOD * JITTER)))


async def main():
    log("start", target=TARGET, port=PORT, seed=SEED, uri=URI)
    ctx = await aiocoap.Context.create_client_context()
    await asyncio.sleep(2)  # let the server bind
    obs = asyncio.ensure_future(observe(ctx))
    await poll(ctx)
    obs.cancel()
    log("stop")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
