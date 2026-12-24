"""ARP messages that claim an address the sender does not own, as facts for the policy engine (rule R-ARP-SPOOF, ADR-015).
Stdlib only. The flow table keeps only the two IP addresses of an ARP message and cannot show this.

Requests count as well as replies, because both change the receiver's address table. The claim is judged against a given
list of MAC addresses, never against one learned from the traffic, which an attacker could write.

The fact names the device that owns the sending MAC, never the one whose address is claimed. If the sender is not clear,
it names nobody and the policy engine can only alert. Someone who forges another device's MAC throughout is not told apart.

Not seen: messages sent only to another device (a switch does not show them to the gateway), and addresses without a listed MAC.

Usage: python arpfacts.py EXP_ID      (JSONL; the manifest must list the devices' MAC addresses)
"""
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402

__version__ = "0.1.0"
ROOT = Path(__file__).resolve().parents[2]
ARP_IPV4 = b"\x00\x01\x08\x00\x06\x04"     # Ethernet hardware, IPv4 addresses


def claims(packets):
    """(ts, claimed IP, claimed MAC, sending MAC) of every ARP message."""
    for ts, linktype, d, _ in packets:
        if linktype != flowmeter.LINKTYPE_ETHERNET:
            raise ValueError(f"link type {linktype}: ARP facts need Ethernet frames")
        off = 14
        while d[off - 2:off] in (b"\x81\x00", b"\x88\xa8"):       # VLAN tags
            off += 4
        if d[off - 2:off] == b"\x08\x06" and len(d) >= off + 28 and d[off:off + 6] == ARP_IPV4:
            yield ts, socket.inet_ntoa(d[off + 14:off + 18]), d[off + 8:off + 14].hex(":"), d[6:12].hex(":")


def facts(packets, inventory, macs, gateway_ip):
    """inventory: IP -> device id. macs: IP -> MAC, from the operator's list."""
    macs = {ip: m.lower() for ip, m in macs.items()}
    if gateway_ip not in macs:
        raise ValueError("the gateway's MAC address is not listed")
    owner = {m: inventory.get(ip, "unknown") for ip, m in macs.items()}
    if len(owner) != len(macs):
        raise ValueError("two devices share a MAC address: one could not be told from the other")
    owner[macs[gateway_ip]] = "unknown"      # the gateway claims no address but its own, so here its MAC is forged
    now = 0.0
    for ts, ip, mac, sender in claims(packets):
        now = max(now, ts)
        if macs.get(ip, mac) != mac:
            yield {"ts": now, "device_id": owner.get(sender, "unknown") if sender == mac else "unknown",
                   "protocol": {"arp_spoof": {"claimed_ip": ip, "src_mac": mac}}}


def exp_facts(exp_id, root=ROOT):
    m = json.loads((Path(root) / "dataset/manifests" / f"{exp_id}.json").read_text())
    inventory, macs = {d["ip"]: d["device_id"] for d in m["devices"]}, m.get("macs") or {}
    if missing := sorted(set(inventory) - set(macs)):
        raise ValueError(f"{exp_id}: no MAC address recorded for {', '.join(missing)}, so claims to them would pass unseen")
    gw = next(d["ip"] for d in m["devices"] if d["role"] == "gateway")
    return facts(flowmeter.read_pcap(Path(root) / m["pcap"]["path"]), inventory, {ip: macs[ip] for ip in inventory}, gw)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for rec in exp_facts(sys.argv[1]):
        print(json.dumps(rec))
