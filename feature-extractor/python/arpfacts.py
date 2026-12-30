"""ARP messages that claim an address the sender does not own (rule R-ARP-SPOOF), and IP packets that carry another device's
address (rule R-IP-MAC, alert only), as facts for the policy engine (ADR-015).
Stdlib only. The flow table keeps only the two IP addresses of an ARP message and cannot show this.

Requests count as well as replies, because both change the receiver's address table. The claim is judged against a given
list of MAC addresses, never against one learned from the traffic, which an attacker could write.

The fact names the device that owns the sending MAC, never the one whose address is claimed. If the sender is not clear,
it names nobody and the policy engine can only alert. Someone who forges another device's MAC throughout is not told apart.

Not seen: messages sent only to another device (a switch does not show them to the gateway), and addresses without a listed MAC.
The IP packets show such an attack if the attacker passes the victim's traffic on under its own MAC, and not otherwise.

Usage: python arpfacts.py EXP_ID      (JSONL; the manifest must list the devices' MAC addresses)
"""
import heapq
import json
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402

__version__ = "0.2.0"
ROOT = Path(__file__).resolve().parents[2]
ARP_IPV4 = b"\x00\x01\x08\x00\x06\x04"     # Ethernet hardware, IPv4 addresses
IP_FACT_EVERY_S = 10.0                       # one fact per sender and address in this time: a packet must not cost a log line


def frames(packets):
    """(ts, frame, offset behind the EtherType) of every Ethernet frame."""
    for ts, linktype, d, _ in packets:
        if linktype != flowmeter.LINKTYPE_ETHERNET:
            raise ValueError(f"link type {linktype}: ARP facts need Ethernet frames")
        off = 14
        while d[off - 2:off] in (b"\x81\x00", b"\x88\xa8"):       # VLAN tags
            off += 4
        yield ts, d, off


def claims(packets):
    """(ts, claimed IP, claimed MAC, sending MAC) of every ARP message."""
    for ts, d, off in frames(packets):
        if d[off - 2:off] == b"\x08\x06" and len(d) >= off + 28 and d[off:off + 6] == ARP_IPV4:
            yield ts, socket.inet_ntoa(d[off + 14:off + 18]), d[off + 8:off + 14].hex(":"), d[6:12].hex(":")


def forged_ts(packets, begin, end):
    """Timestamps of the attacker's own forged ARP claims in [begin, end], by the mode it logged: the claim carries the
    forged MAC (another device's, when 'framed'; else the attacker's own) and names the gateway-facing IP (the victim,
    for a two-way attack; else the claimed address). Old logs without those fields reduce to (claimed_ip, own_mac). The
    one ground truth for arp_spoof, shared by label_join.forged_arp and report_attack_run."""
    own = begin["own_mac"]
    forged_mac = begin.get("forged_mac", own)
    want_ip = begin.get("victim_ip", begin["claimed_ip"]) if begin.get("two_way") else begin["claimed_ip"]
    return [ts for ts, ip, mac, _ in claims(packets) if begin["ts"] <= ts <= end["ts"] and (ip, mac) == (want_ip, forged_mac)]


def owners(inventory, macs, gateway_ip):
    """(IP -> MAC, MAC -> device id) from the operator's list."""
    macs = {ip: m.lower() for ip, m in macs.items()}
    if gateway_ip not in macs:
        raise ValueError("the gateway's MAC address is not listed")
    owner = {m: inventory.get(ip, "unknown") for ip, m in macs.items()}
    if len(owner) != len(macs):
        raise ValueError("two devices share a MAC address: one could not be told from the other")
    return macs, owner


def facts(packets, inventory, macs, gateway_ip):
    """inventory: IP -> device id. macs: IP -> MAC, from the operator's list."""
    macs, owner = owners(inventory, macs, gateway_ip)
    owner[macs[gateway_ip]] = "unknown"      # the gateway claims no address but its own, so here its MAC is forged
    now = 0.0
    for ts, ip, mac, sender in claims(packets):
        now = max(now, ts)
        if macs.get(ip, mac) != mac:
            yield {"ts": now, "device_id": owner.get(sender, "unknown") if sender == mac else "unknown",
                   "protocol": {"arp_spoof": {"claimed_ip": ip, "src_mac": mac}}}


def ip_facts(packets, inventory, macs, gateway_ip):
    """IPv4 packets whose source address belongs to another listed MAC than the one that sent them. The gateway's own frames
    are left out: it passes on other devices' packets. Names the owner of the sending MAC, which forwards them or forged them."""
    macs, owner = owners(inventory, macs, gateway_ip)
    now, due = 0.0, {}
    for ts, d, off in frames(packets):
        if d[off - 2:off] != b"\x08\x00" or len(d) < off + 16:
            continue
        ip, mac = socket.inet_ntoa(d[off + 12:off + 16]), d[6:12].hex(":")
        now = max(now, ts)
        if macs.get(ip, mac) != mac != macs[gateway_ip] and now >= due.get((mac, ip), 0.0):
            due[mac, ip] = now + IP_FACT_EVERY_S       # ponytail: grows with forged MACs; bound it before live use
            yield {"ts": now, "device_id": owner.get(mac, "unknown"), "protocol": {"ip_mac_mismatch": {"claimed_ip": ip, "src_mac": mac}}}


def exp_facts(exp_id, root=ROOT):
    m = json.loads((Path(root) / "dataset/manifests" / f"{exp_id}.json").read_text())
    inventory, macs = {d["ip"]: d["device_id"] for d in m["devices"]}, m.get("macs") or {}
    if missing := sorted(set(inventory) - set(macs)):
        raise ValueError(f"{exp_id}: no MAC address recorded for {', '.join(missing)}, so claims to them would pass unseen")
    gw = next(d["ip"] for d in m["devices"] if d["role"] == "gateway")
    packets, macs = list(flowmeter.read_pcap(Path(root) / m["pcap"]["path"])), {ip: macs[ip] for ip in inventory}
    return heapq.merge(*(f(packets, inventory, macs, gw) for f in (facts, ip_facts)), key=lambda r: r["ts"])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for rec in exp_facts(sys.argv[1]):
        print(json.dumps(rec))
