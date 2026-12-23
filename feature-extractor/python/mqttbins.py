"""MQTT control-packet counts per (device, bin), to be joined to timebins.py rows. Stdlib only.

Streams are reassembled per TCP direction, so packets split over segments and several packets in one segment both count.
The device is the client's inventory address. The client id is only compared with it: a rule keyed on the claimed id
would be passed by anyone who claims another device's id.

Usage: python mqttbins.py EXP_ID [--bin 2] [--facts]     (--facts: protocol facts for the policy engine, JSONL)
"""
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402

__version__ = "0.1.0"
ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "schema" / "mqttbin_schema_v0.1.0.json").read_text())
FEATURES = [f["name"] for f in SCHEMA["fields"]]
POLICY = [f["name"] for f in SCHEMA["fields"] if f["group"] == "policy"]
# broker port -> topic prefixes a device may use; mirrors testbed/brokers/acl_*.conf with the inventory name for %c
NAMESPACE = {1883: ("home/{device}/",), 1884: ("home/{device}/", "ops/")}
MAX_PACKET = 1 << 18  # a longer declared length stops the stream: bounded memory on hostile input
CONNECT, CONNACK, PUBLISH, SUBSCRIBE, SUBACK = 1, 2, 3, 8, 9


def _varint(b, i):
    """(value, next index); IndexError when incomplete, ValueError when longer than MQTT allows."""
    v = 0
    for k in range(4):
        v |= (b[i + k] & 0x7F) << (7 * k)
        if not b[i + k] & 0x80:
            return v, i + k + 1
    raise ValueError("remaining length")


def _string(b, i):
    n = int.from_bytes(b[i:i + 2], "big")
    if i + 2 + n > len(b):
        raise ValueError("string exceeds packet")
    return b[i + 2:i + 2 + n].decode("utf-8", "replace"), i + 2 + n


class Stream:
    """One direction of one TCP connection: in-order bytes in, complete MQTT packets out."""

    def __init__(self):
        self.next, self.buf, self.dead = None, bytearray(), False

    def feed(self, seq, payload, syn):
        if syn:
            self.next, self.buf, self.dead = (seq + 1) & 0xFFFFFFFF, bytearray(), False
            return
        if self.dead or not payload:
            return
        if self.next is None:
            self.next = seq  # capture started inside the connection: assume a packet boundary
        behind = (self.next - seq) & 0xFFFFFFFF
        if behind >= 0x80000000:  # a segment is missing: framing is lost until the next SYN
            self.dead = True      # ponytail: no out-of-order queue; add one if captures ever reorder
            return
        new = payload[behind:]    # drops retransmitted bytes
        self.next = (self.next + len(new)) & 0xFFFFFFFF
        self.buf += new
        while len(self.buf) >= 2:
            try:
                n, start = _varint(self.buf, 1)
            except IndexError:
                return
            except ValueError:
                self.dead = True
                return
            if n > MAX_PACKET or not self.buf[0] >> 4:
                self.dead = True
                return
            if len(self.buf) < start + n:
                return
            head, body = self.buf[0], bytes(self.buf[start:start + n])
            del self.buf[:start + n]
            yield head, body


def _parse(head, body, level):
    """One control packet -> (kind, detail); level is the protocol level of the connection's CONNECT."""
    kind = head >> 4
    if kind == CONNECT:
        _, i = _string(body, 0)
        v5 = body[i] >= 5
        i += 4
        if v5:
            n, i = _varint(body, i)
            i += n
        return kind, _string(body, i)[0]
    if kind == CONNACK:
        return kind, body[1] != 0
    if kind == PUBLISH:
        return kind, _string(body, 0)[0]
    if kind == SUBSCRIBE:
        i, out = 2, []
        if level >= 5:
            n, i = _varint(body, i)
            i += n
        while i < len(body):
            t, i = _string(body, i)
            out.append(t)
            i += 1
        return kind, out
    if kind == SUBACK:
        i = 2
        if level >= 5:
            n, i = _varint(body, i)
            i += n
        return kind, sum(c >= 0x80 for c in body[i:])
    return kind, None


def events(pcap_path, ports=tuple(NAMESPACE)):
    """(ts, client_ip, broker_port, from_client, kind, detail) per parsed control packet, capture order."""
    streams, levels = defaultdict(Stream), {}
    for ts, linktype, data, _ in flowmeter.read_pcap(pcap_path):
        p = flowmeter.parse_packet(linktype, data)
        if p is None or p["proto"] != 6 or not {p["sport"], p["dport"]} & set(ports):
            continue
        up = p["dport"] in ports
        client, port = ((p["src"], p["sport"]), p["dport"]) if up else ((p["dst"], p["dport"]), p["sport"])
        conn = (client, p["dst"] if up else p["src"], port)
        ip = {flowmeter.LINKTYPE_ETHERNET: 18 if data[12:14] == b"\x81\x00" else 14, flowmeter.LINKTYPE_SLL: 16}.get(linktype, 20)  # as parse_packet
        tcp = ip + (data[ip] & 0x0F) * 4
        end = ip + struct.unpack("!H", data[ip + 2:ip + 4])[0]
        seq = struct.unpack("!I", data[tcp + 4:tcp + 8])[0]
        payload = data[tcp + (data[tcp + 12] >> 4) * 4:end]
        for head, body in streams[conn, up].feed(seq, payload, bool(p["flags"] & flowmeter.TCP_SYN)):
            try:
                if head >> 4 == CONNECT:
                    levels[conn] = body[_string(body, 0)[1]]
                kind, detail = _parse(head, body, levels.get(conn, 4))
            except (ValueError, IndexError):
                streams[conn, up].dead = True
                break
            yield ts, client[0], port, up, kind, detail


def allowed(topic, device, port, namespace=NAMESPACE):
    """A filter that starts with a wildcard-free prefix can only match topics under it."""
    return any(topic.startswith(p.format(device=device)) for p in namespace.get(port, ()))


def device_bins(evs, inventory, first_ts, bin_s, namespace=NAMESPACE):
    """{(device_id, bin): {feature: count}}; inventory = {ip: device_id}. Bins without MQTT are absent."""
    acc, topics, known = defaultdict(Counter), defaultdict(set), defaultdict(set)
    for ts, ip, port, up, kind, detail in evs:
        dev = inventory.get(ip)
        if dev is None:
            continue
        key = (dev, int((ts - first_ts) // bin_s))
        c = acc[key]
        c["mqtt_visible"] = 1
        if up and kind == CONNECT:
            c["mqtt_connects"] += 1
            c["mqtt_id_mismatch"] += detail != dev
        elif not up and kind in (CONNACK, SUBACK):
            c["mqtt_refused"] += int(detail)
        elif up and kind in (PUBLISH, SUBSCRIBE):
            used = [detail] if kind == PUBLISH else detail
            c["mqtt_publishes" if kind == PUBLISH else "mqtt_subscribes"] += len(used)
            for t in used:
                c["mqtt_wildcards"] += kind == SUBSCRIBE and ("#" in t or "+" in t)
                c["mqtt_outside_ns"] += not allowed(t, dev, port, namespace)
                c["mqtt_topics_new"] += t not in known[dev]
                known[dev].add(t)
                topics[key].add(t)
    return {k: {f: len(topics[k]) if f == "mqtt_topics" else int(c[f]) for f in FEATURES} for k, c in acc.items()}


def facts(evs, inventory, namespace=NAMESPACE):
    """Protocol facts for gateway/policy/engine.py: CONNECTs per source in the second that just ended, and every
    use of a topic outside the device's namespace (`mqtt_topic_violation`, rule R-MQTT-TOPIC)."""
    count, second = Counter(), None
    for ts, ip, port, up, kind, detail in evs:
        if second is not None and int(ts) != second:
            for src, n in sorted(count.items()):
                yield {"ts": second + 1.0, "device_id": inventory.get(src, "unknown"), "src_ip": src, "protocol": {"mqtt_connect_rate": float(n)}}
            count.clear()
        second = int(ts)
        if up and kind == CONNECT:
            count[ip] += 1
        elif up and kind in (PUBLISH, SUBSCRIBE):
            for t in [detail] if kind == PUBLISH else detail:
                if not allowed(t, inventory.get(ip), port, namespace):
                    yield {"ts": ts, "device_id": inventory.get(ip, "unknown"), "src_ip": ip,
                           "protocol": {"mqtt_topic_violation": {"operation": "publish" if kind == PUBLISH else "subscribe", "topic": t[:200]}}}
    for src, n in sorted(count.items()):
        yield {"ts": second + 1.0, "device_id": inventory.get(src, "unknown"), "src_ip": src, "protocol": {"mqtt_connect_rate": float(n)}}


def load(exp_id, root=ROOT):
    m = json.loads((Path(root) / "dataset/manifests" / f"{exp_id}.json").read_text())
    return m, Path(root) / m["pcap"]["path"], {d["ip"]: d["device_id"] for d in m["devices"]}


def exp_bins(exp_id, bin_s, root=ROOT):
    m, pcap, inventory = load(exp_id, root)
    first = m["capture"]["first_packet_ts"]  # the origin timebins.py uses
    return device_bins(events(pcap), inventory, first, bin_s)


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    if "--facts" in a:
        _, pcap, inventory = load(a[0])
        for rec in facts(events(pcap), inventory):
            print(json.dumps(rec))
    else:
        for (dev, b), row in sorted(exp_bins(a[0], float(a[a.index("--bin") + 1]) if "--bin" in a else 2.0).items()):
            print(json.dumps({"device_id": dev, "bin_index": b, **row}))
