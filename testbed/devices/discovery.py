"""Benign host discovery: a slow, bounded, one-pass sweep of the device's own LAN at start-up.

A deliberate dataset control (ADR-009), not a claim about what real plugs do: without it every
ARP/ICMP sweep pair in the dataset would belong to an attack. It runs next to the device's normal
workload, is off unless DISCOVERY_CIDR is set, and is never inside a label window, so it is benign.

ARP who-has for each on-link host (L2, never blocks on an absent host), then one ICMP echo to each
routed address in DISCOVERY_PING. Events are discovery_start/_stop, never *_begin/_end, so the
label-window resolver cannot mistake them for an attack. One JSON line per event (ADR-003).
"""
import json
import os
import random
import time
from ipaddress import ip_network

DEVICE_ID = os.environ.get("DEVICE_ID", "device")
OWN_IP = os.environ["OWN_IP"]
CIDR = os.environ["DISCOVERY_CIDR"]
PING = [h for h in (os.environ.get("DISCOVERY_PING") or os.environ.get("BROKER_HOST", "10.10.2.10")).split(",") if h]
RATE = min(float(os.environ.get("DISCOVERY_RATE_PPS", "4")), 10.0)  # hard ceiling: discovery stays slow
START_S = float(os.environ.get("DISCOVERY_START_S", "5"))
MAX_HOSTS = 254
rng = random.Random(int(os.environ.get("SEED", "1")))


def log(event, **kw):
    print(json.dumps({"ts": time.time(), "device_id": DEVICE_ID, "event": event, **kw}) + "\n", end="", flush=True)  # one write per line


def main():
    from scapy.all import ARP, ICMP, IP, Ether, send, sendp

    hosts = [str(h) for h in ip_network(CIDR, strict=False).hosts() if str(h) != OWN_IP][:MAX_HOSTS]
    time.sleep(START_S)
    log("discovery_start", cidr=CIDR, hosts=len(hosts), rate_pps=RATE, ping=PING)
    for h in hosts:
        sendp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=OWN_IP, pdst=h), verbose=0)
        time.sleep(max(0.05, rng.gauss(1 / RATE, 0.3 / RATE)))
    echo_id = rng.randint(1, 65535)
    for i, h in enumerate(PING):
        send(IP(dst=h) / ICMP(id=echo_id, seq=i), verbose=0)
        time.sleep(1 / RATE)
    log("discovery_stop", arp_probes=len(hosts), icmp_probes=len(PING))


if __name__ == "__main__":
    main()
