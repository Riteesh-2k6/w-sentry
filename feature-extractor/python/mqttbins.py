"""MQTT control-packet counts per (device, bin), to be joined to timebins.py rows, and MQTT facts for the policy engine.
Stdlib only.

A client byte counts once the broker has acknowledged it. So forged, misplaced or decoy segments, which the broker's own
TCP drops, change nothing, and reordered or repeated ones are put right. A connection that cannot be followed (bytes
missing in the capture, two versions of the same bytes, IP fragments, urgent data, not MQTT, opened before the capture) gives an UNREADABLE event:
silence never stands for "nothing wrong". Someone who can forge both directions of a connection is not detected here.

The device is the client's inventory address. The client id is only compared with it: a rule keyed on the claimed id
would be passed by anyone who claims another device's id.

Usage: python mqttbins.py EXP_ID [--bin 2] [--facts]     (--facts: protocol facts for the policy engine, JSONL)
"""
import json
import struct
import sys
from collections import Counter, OrderedDict, defaultdict, deque, namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402

__version__ = "0.3.0"
ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "schema" / "mqttbin_schema_v0.1.0.json").read_text())
FEATURES = [f["name"] for f in SCHEMA["fields"]]
POLICY = [f["name"] for f in SCHEMA["fields"] if f["group"] == "policy"]
# broker port -> topic prefixes a device may use; mirrors testbed/brokers/acl_*.conf with the inventory name for %c
NAMESPACE = {1883: ("home/{device}/",), 1884: ("home/{device}/",)}
USER_NAMESPACE = {(1884, "operator"): ("ops/",)}   # only for listeners that check a password
MAX_PACKET = 1 << 17       # bytes kept of one packet; more than the longest topic (65535)
WINDOW = 1 << 18           # bytes a client may have in flight; a larger one ends as "missing bytes"
MAX_CONNECTIONS = 256      # followed at once, and as many not yet confirmed; the source with the most loses its oldest.
                           # ponytail: worst case about 0.3 GB, if every client keeps a full window open; count bytes if that matters
MAX_ALIASES = 256
LOGIN_REFUSED = {4, 5, 0x86, 0x87}   # CONNACK: bad user name or password, not authorised (3.1.1 and 5); not "server busy" and the like
LOGIN_WINDOW_S = 60.0      # failed logins are counted over this time
CONNECT, CONNACK, PUBLISH, SUBSCRIBE, SUBACK = 1, 2, 3, 8, 9
WILL, UNREADABLE = "will", "unreadable"   # event kinds that are no control packet; not counted in the bins

Event = namedtuple("Event", "ts ip port up kind detail conn")   # up: from the client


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


PROPERTY_BYTES = {**dict.fromkeys((0x01, 0x17, 0x19, 0x24, 0x25, 0x28, 0x29, 0x2A), 1), **dict.fromkeys((0x13, 0x21, 0x22, 0x23), 2),
                  **dict.fromkeys((0x02, 0x11, 0x18, 0x27), 4)}
PROPERTY_STRINGS = {**dict.fromkeys((0x03, 0x08, 0x09, 0x12, 0x15, 0x16, 0x1A, 0x1C, 0x1F), 1), 0x26: 2}


def _topic_alias(b, i):
    """The topic alias among the MQTT 5 properties at i, or None."""
    n, i = _varint(b, i)
    end, found = i + n, None
    while i < end:
        kind, i = b[i], i + 1
        if kind == 0x0B:
            _, i = _varint(b, i)
        elif kind in PROPERTY_BYTES:
            if kind == 0x23:
                found = int.from_bytes(b[i:i + 2], "big")
            i += PROPERTY_BYTES[kind]
        elif kind in PROPERTY_STRINGS:
            for _ in range(PROPERTY_STRINGS[kind]):
                _, i = _string(b, i)
        else:
            raise ValueError("unknown property")
    if i != end or end > len(b):
        raise ValueError("properties exceed packet")
    return found


class Half:
    """One direction of a TCP connection: segments in any order in, MQTT packets out of the bytes that are released."""

    def __init__(self, seq):
        self.next = seq                                # sequence number of data[0]
        self.data, self.have = bytearray(), bytearray()    # received, not released; have[i] = 1 where data[i] is known
        self.released = 0                              # bytes released so far
        self.marks = deque()                           # (stream position known without a hole, since when); both only grow
        self.buf, self.at, self.skip = bytearray(), 0, 0   # released, not parsed; stream position of buf[0]; rest of a long packet
        self.lost = None                               # why this direction cannot be followed any more

    def put(self, seq, payload, ts):
        off = (seq - self.next) & 0xFFFFFFFF
        if off >= 0x80000000:                          # starts in released bytes: only the rest is new
            payload, off = payload[0x100000000 - off:], 0
        end = off + len(payload)
        if self.lost or not payload or end > WINDOW:
            return
        if end > len(self.data):
            grow = bytes(end - len(self.data))
            self.data += grow
            self.have += grow
        if self.have.find(1, off, end) >= 0 and any(h and a != b for h, a, b in zip(self.have[off:end], self.data[off:end], payload)):
            self.lost = "two versions of the same bytes"
            return
        before = self.ready()
        self.data[off:end], self.have[off:end] = payload, b"\1" * len(payload)
        if self.ready() > before:
            self.marks.append((self.released + self.ready(), ts))

    def ready(self):
        """Bytes at the front without a hole."""
        n = self.have.find(0)
        return len(self.have) if n < 0 else n

    def packets(self, n):
        """Release n bytes; yields (time of the segment that completed it, first byte, body) per packet."""
        if self.lost or not n:
            return
        if n > self.ready():
            self.lost = "bytes missing in the capture"
            return
        buf = self.buf
        buf += self.data[:n]
        del self.data[:n], self.have[:n]
        self.next, self.released = (self.next + n) & 0xFFFFFFFF, self.released + n
        while True:
            if self.skip:
                k = min(self.skip, len(buf))
                del buf[:k]
                self.skip, self.at = self.skip - k, self.at + k
            if len(buf) < 2:
                break
            try:
                size, start = _varint(buf, 1)
            except IndexError:
                break
            except ValueError:
                self.lost = "not MQTT"
                return
            kept = start + min(size, MAX_PACKET)       # of a longer PUBLISH only the end of the payload is cut
            if not buf[0] >> 4 or (size > MAX_PACKET and buf[0] >> 4 != PUBLISH):
                self.lost = "not MQTT"
                return
            if len(buf) < kept:
                break
            head, body = buf[0], bytes(buf[start:kept])
            del buf[:kept]
            self.at, self.skip = self.at + kept, start + size - kept
            while self.marks[0][0] < self.at:
                self.marks.popleft()
            yield self.marks[0][1], head, body


class Connection:
    def __init__(self, up=0, down=None, seen_open=True):
        self.up, self.down = Half(up), None if down is None else Half(down)
        self.seen_open = seen_open                     # False: opened before the capture, so a packet boundary is only assumed
        self.level, self.user = None, None             # of the CONNECT
        self.accepted = None                           # by the CONNACK; None: not seen
        self.heard = False                             # the broker acknowledged something the client said
        self.login_refused = False                     # the first CONNACK refused the credentials; facts() counts it once
        self.reset = False                             # by the client
        self.fin = None                                # sequence number after the client's FIN
        self.aliases = {}
        self.used = False                              # the client named a topic
        self.held = []                                 # facts(): violations waiting for the CONNACK
        self.reported = False
        self.opened = None                             # sequence numbers of the SYN-ACK


def _parse(head, body, c, up):
    """One control packet -> [(kind, detail)]. Raises ValueError or IndexError."""
    kind, v5 = head >> 4, c.level == 5
    if up and c.seen_open and (kind == CONNECT) != (c.level is None):
        raise ValueError("first packet is no CONNECT, or a second CONNECT")
    if up and kind == CONNECT:
        name, i = _string(body, 0)
        if name not in ("MQTT", "MQIsdp"):
            raise ValueError("protocol name")
        c.level, flags = body[i] & 0x7F, body[i + 1]   # 0x80: Mosquitto's flag for a bridge
        i += 4
        if c.level == 5:
            n, i = _varint(body, i)
            i += n
        client, i = _string(body, i)
        out = [(CONNECT, client)]
        if flags & 4:
            if c.level == 5:
                n, i = _varint(body, i)
                i += n
            topic, i = _string(body, i)
            _, i = _string(body, i)
            out.append((WILL, topic))
        if flags & 128:
            c.user, i = _string(body, i)
        return out
    if not up and kind == CONNACK:
        if c.accepted is None:
            c.accepted = body[1] == 0
            c.login_refused = body[1] in LOGIN_REFUSED   # the broker's word is enough: the CONNECT may be unreadable, on purpose too
        return [(kind, body[1] != 0)]
    if kind == PUBLISH:
        topic, i = _string(body, 0)
        if up and v5:
            alias = _topic_alias(body, i + (2 if head & 6 else 0))
            if topic and alias is not None:
                if len(c.aliases) >= MAX_ALIASES:
                    raise ValueError("too many aliases")
                c.aliases[alias] = topic
            elif not topic:
                if alias not in c.aliases:
                    raise ValueError("unknown alias")
                topic = c.aliases[alias]
        return [(kind, topic)]
    if kind == SUBSCRIBE:
        i, out = 2, []
        if v5:
            n, i = _varint(body, i)
            i += n
        while i < len(body):
            t, i = _string(body, i)
            out.append(t)
            i += 1
        return [(kind, out)]
    if kind == SUBACK:
        i = 2
        if v5:
            n, i = _varint(body, i)
            i += n
        return [(kind, sum(x >= 0x80 for x in body[i:]))]
    return [(kind, None)]


def events(pcap_path, ports=tuple(NAMESPACE)):
    """One Event per parsed control packet, plus WILL topics and one UNREADABLE per connection that cannot be followed.
    `ts` is the time of the packet; events come out when the broker acknowledges it, so times can step back a little."""
    fragments = {}                                     # source -> when its fragments were last reported
    live, unconfirmed = OrderedDict(), OrderedDict()   # unconfirmed: no client byte acknowledged yet, so a flood stays in there

    def unreadable(ts, key, c, why):
        if not c.reported:
            c.reported = True
            yield Event(ts, key[0], key[3], True, UNREADABLE, why, c)

    def read(key, c, half, n, ts):
        up = half is c.up
        for t, head, body in half.packets(n):
            try:
                found = _parse(head, body, c, up)
            except (ValueError, IndexError):
                half.lost = "not MQTT, or not as expected"
                break
            for kind, detail in found:
                c.used |= up and kind in (WILL, PUBLISH, SUBSCRIBE)
                yield Event(t, key[0], key[3], up, kind, detail, c)
        if half.lost and (up or c.accepted is None):   # after the CONNACK nothing here depends on the broker's side
            yield from unreadable(ts, key, c, half.lost)

    for ts, linktype, data, _ in flowmeter.read_pcap(pcap_path):
        p = flowmeter.parse_packet(linktype, data)
        if p is None or p["proto"] != 6:
            continue
        ip = {flowmeter.LINKTYPE_ETHERNET: 18 if data[12:14] == b"\x81\x00" else 14, flowmeter.LINKTYPE_SLL: 16}.get(linktype, 20)  # as parse_packet
        if struct.unpack("!H", data[ip + 6:ip + 8])[0] & 0x3FFF:
            # not put together here, and only the first one has ports, so every TCP fragment counts: normal TCP sends none
            if ts - fragments.get(p["src"], -60.0) >= 60:
                if len(fragments) >= MAX_CONNECTIONS:
                    fragments.clear()
                fragments[p["src"]] = ts
                yield Event(ts, p["src"], 0, True, UNREADABLE, "IP fragments", Connection())
            continue
        if not {p["sport"], p["dport"]} & set(ports):
            continue
        a, b, flags = (p["src"], p["sport"]), (p["dst"], p["dport"]), p["flags"]
        tcp = ip + (data[ip] & 0x0F) * 4
        if len(data) < tcp + 20 or data[tcp + 12] >> 4 < 5:
            continue
        seq, ack = struct.unpack("!II", data[tcp + 4:tcp + 12])
        payload = data[tcp + (data[tcp + 12] >> 4) * 4:ip + struct.unpack("!H", data[ip + 2:ip + 4])[0]]
        syn, up = flags & flowmeter.TCP_SYN, b[1] in ports
        if up and a[1] in ports:                       # both ports are broker ports: the SYN-ACK told who the broker is
            up = not (syn and flags & flowmeter.TCP_ACK) and b + a not in live and b + a not in unconfirmed
        key = a + b if up else b + a
        c = live.get(key) or unconfirmed.get(key)
        if up:
            if syn:
                continue                               # counts when the broker answers it
            if payload and not flags & flowmeter.TCP_RST and (c is None or not c.seen_open and key in unconfirmed and (seq - c.up.next) & 0xFFFFFFFF > WINDOW):
                c = unconfirmed[key] = Connection(seq, seen_open=False)
            if c is None:
                continue
            if payload and c.reset:
                yield from unreadable(ts, key, c, "went on after a reset")
            if flags & flowmeter.TCP_RST:
                # in the right place it means that the broker had all before it, though it will not acknowledge that any more
                at = (seq - c.up.next) & 0xFFFFFFFF
                if at != c.up.ready() and c.up.ready() and at < WINDOW and c.seen_open:
                    yield from unreadable(ts, key, c, "reset in an unexpected place")
                elif at == c.up.ready() and (c.seen_open or key in live):
                    c.reset = True
                    yield from read(key, c, c.up, c.up.ready(), ts)
                    if c.used and c.seen_open and c.accepted is None:
                        yield from unreadable(ts, key, c, "no CONNACK")
                continue
            if payload and flags & 0x20 and (seq - c.up.next) & 0xFFFFFFFF < WINDOW:
                c.up.lost = c.up.lost or "urgent data"     # a receiver may leave the urgent byte out of the stream
                yield from read(key, c, c.up, 0, ts)
            c.up.put(seq, payload, ts)
            if flags & flowmeter.TCP_FIN:
                c.fin = (seq + len(payload) + 1) & 0xFFFFFFFF
            if c.accepted is None and c.down and flags & flowmeter.TCP_ACK and 0 < (ack - c.down.next) & 0xFFFFFFFF < WINDOW:
                # the client has, or claims to have, more of the broker's bytes than we do; a CONNACK that still comes is read
                yield from unreadable(ts, key, c, "bytes missing in the capture")
        elif syn:
            if flags & flowmeter.TCP_ACK and (c is None or c.opened != (seq, ack)):
                live.pop(key, None)
                c = unconfirmed[key] = Connection(ack, (seq + 1) & 0xFFFFFFFF)
                c.opened = seq, ack
        elif c:
            if not flags & flowmeter.TCP_RST:
                n = (ack - c.up.next) & 0xFFFFFFFF if flags & flowmeter.TCP_ACK else 0
                n -= n == c.up.ready() + 1 and ack == c.fin   # the FIN itself takes one number
                if n >= 0x80000000:                    # an old acknowledgement
                    n = 0
                c.heard |= bool(n) or not c.seen_open
                if key in unconfirmed and (n or not c.seen_open):   # no reset, so the broker knows this connection
                    live[key] = unconfirmed.pop(key)
                    if not c.seen_open:
                        yield from unreadable(ts, key, c, "opened before the capture")
                yield from read(key, c, c.up, n, ts)
                if payload and c.heard:                # a broker never speaks first: anything earlier is forged
                    c.down = c.down or Half(seq)
                    c.down.put(seq, payload, ts)
                    yield from read(key, c, c.down, c.down.ready(), ts)
            if flags & (flowmeter.TCP_RST | flowmeter.TCP_FIN):
                if c.used and c.seen_open and c.accepted is None:
                    yield from unreadable(ts, key, c, "no CONNACK")
                live.pop(key, None)
                unconfirmed.pop(key, None)
                continue
        for table in (live, unconfirmed):
            if key in table:
                table.move_to_end(key)
            if len(table) > MAX_CONNECTIONS:
                most = Counter(k[0] for k in table).most_common(1)[0][0]
                old = next(k for k in table if k[0] == most)
                gone = table.pop(old)
                if table is live and not gone.reset:
                    yield from unreadable(ts, old, gone, "too many connections")


def allowed(topic, device, port, user=None, namespace=NAMESPACE):
    """A filter that starts with a wildcard-free prefix can only match topics under it. `user` is the name the broker checked."""
    if device is None:
        return False
    own = [p.format(device=device) for p in namespace.get(port, ())] + list(USER_NAMESPACE.get((port, user), ()))
    return any(topic.startswith(p) or topic == p[:-1] for p in own)


def _used(e):
    """The topics of a PUBLISH, SUBSCRIBE or WILL event."""
    return e.detail if e.kind == SUBSCRIBE else [e.detail]


def _filter(e, topic):
    """The filter behind a shared subscription, $share/<group>/<filter>."""
    return topic.split("/", 2)[2] if e.kind == SUBSCRIBE and topic.startswith("$share/") and topic.count("/") > 1 else topic


def device_bins(evs, inventory, first_ts, bin_s, namespace=NAMESPACE):
    """{(device_id, bin): {feature: count}}; inventory = {ip: device_id}. Bins without MQTT are absent."""
    acc, topics, known = defaultdict(Counter), defaultdict(set), defaultdict(set)
    for e in evs:
        dev = inventory.get(e.ip)
        if dev is None or e.kind in (WILL, UNREADABLE):
            continue
        key = (dev, int((e.ts - first_ts) // bin_s))
        c = acc[key]
        c["mqtt_visible"] = 1
        if e.up and e.kind == CONNECT:
            c["mqtt_connects"] += 1
            c["mqtt_id_mismatch"] += e.detail != dev
        elif not e.up and e.kind in (CONNACK, SUBACK):
            c["mqtt_refused"] += int(e.detail)
        elif e.up and e.kind in (PUBLISH, SUBSCRIBE):
            used = _used(e)
            c["mqtt_publishes" if e.kind == PUBLISH else "mqtt_subscribes"] += len(used)
            for t in used:
                c["mqtt_wildcards"] += e.kind == SUBSCRIBE and ("#" in t or "+" in t)
                c["mqtt_outside_ns"] += not allowed(_filter(e, t), dev, e.port, e.conn.user, namespace)
                c["mqtt_topics_new"] += t not in known[dev]
                known[dev].add(t)
                topics[key].add(t)
    return {k: {f: len(topics[k]) if f == "mqtt_topics" else int(c[f]) for f in FEATURES} for k, c in acc.items()}


def facts(evs, inventory, namespace=NAMESPACE):
    """Protocol facts for gateway/policy/engine.py, each at the packet that shows it and never dated backwards:
    `mqtt_connect_rate`      at every CONNECT: CONNECTs of this source in the last second
    `mqtt_topic_violation`   a topic outside the device's namespace, on a connection the broker accepted (rule R-MQTT-TOPIC)
    `mqtt_login_failures`    at every login the broker refused for its credentials: how many of this source in the last minute (rule R-MQTT-LOGIN)
    `mqtt_unreadable`        once per connection that cannot be followed (rule R-MQTT-UNREADABLE)"""
    recent, failed, now = defaultdict(deque), defaultdict(lambda: deque(maxlen=256)), 0.0
    for e in evs:
        now = max(now, e.ts)
        base = {"ts": now, "device_id": inventory.get(e.ip, "unknown"), "src_ip": e.ip}
        violation = lambda op: {**base, "protocol": {"mqtt_topic_violation": {"operation": op}}}
        if e.kind == UNREADABLE:
            yield {**base, "protocol": {"mqtt_unreadable": {"reason": e.detail}}}
        elif e.kind == CONNECT and e.up:
            q = recent[e.ip]
            q.append(now)
            while q[0] <= now - 1:
                q.popleft()
            yield {**base, "protocol": {"mqtt_connect_rate": float(len(q))}}
        elif e.kind == CONNACK and not e.up:
            held, e.conn.held = e.conn.held, []
            if e.conn.accepted:
                yield from map(violation, held)
            elif e.conn.login_refused:                 # also on a connection not seen from its start
                e.conn.login_refused = False
                q = failed[e.ip]
                q.append(now)
                while q[0] <= now - LOGIN_WINDOW_S:
                    q.popleft()
                yield {**base, "protocol": {"mqtt_login_failures": len(q)}}
        elif e.up and e.kind in (WILL, PUBLISH, SUBSCRIBE) and e.conn.seen_open and e.conn.accepted is not False:
            for t in _used(e):
                if not allowed(_filter(e, t), inventory.get(e.ip), e.port, e.conn.user, namespace):
                    op = "subscribe" if e.kind == SUBSCRIBE else "publish"
                    if e.conn.accepted:
                        yield violation(op)
                    elif op not in e.conn.held:
                        e.conn.held.append(op)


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
