"""Reference flow feature extractor (schema iotv2-flow, see ../schema/). Stdlib only.

Reads a libpcap file (Ethernet, Linux cooked v1/v2), assembles bidirectional flows and
writes one CSV row per flow in schema field order. The same assembler is meant to run
on live packets later (feed `FlowTable.add` from a raw socket); offline and live paths
share this code on purpose (ADR-002, ADR-006).

Usage: python flowmeter.py IN.pcap OUT.csv [--timeout 120]
Prints a JSON summary (packet counts, flow count, versions) on stdout.
"""
import csv
import json
import socket
import statistics
import struct
import sys
from pathlib import Path

__version__ = "0.2.0"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "flow_schema_v0.2.0.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text())
FIELDS = [f["name"] for f in SCHEMA["fields"]]

LINKTYPE_ETHERNET, LINKTYPE_SLL, LINKTYPE_SLL2 = 1, 113, 276
ICMP_ECHO = (0, 8)  # echo reply, echo request
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def read_pcap(path):
    """Yield (timestamp_seconds, linktype, frame_bytes, original_length)."""
    with open(path, "rb") as fh:
        head = fh.read(24)
        magic = struct.unpack("<I", head[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = ">"
        else:
            raise ValueError(f"not a libpcap file (magic {magic:#x}); pcapng is not supported yet")
        nanos = struct.unpack(endian + "I", head[:4])[0] == 0xA1B23C4D
        linktype = struct.unpack(endian + "I", head[20:24])[0] & 0x0FFFFFFF
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                return
            sec, frac, caplen, origlen = struct.unpack(endian + "IIII", rec)
            data = fh.read(caplen)
            ts = sec + frac / (1e9 if nanos else 1e6)
            yield ts, linktype, data, origlen


def parse_packet(linktype, data):
    """Return a dict with L3/L4 fields, or None for frames we do not model."""
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        eth_type = struct.unpack("!H", data[12:14])[0]
        off = 14
        if eth_type == 0x8100 and len(data) >= 18:  # 802.1Q
            eth_type = struct.unpack("!H", data[16:18])[0]
            off = 18
    elif linktype == LINKTYPE_SLL:
        eth_type, off = struct.unpack("!H", data[14:16])[0], 16
    elif linktype == LINKTYPE_SLL2:
        eth_type, off = struct.unpack("!H", data[0:2])[0], 20
    else:
        return None

    if eth_type == 0x0806 and len(data) >= off + 28:  # ARP: keep sender/target IPs
        return {"proto": 2054, "src": socket.inet_ntoa(data[off + 14:off + 18]),
                "dst": socket.inet_ntoa(data[off + 24:off + 28]), "sport": 0, "dport": 0,
                "flags": 0, "payload": 0}
    if eth_type != 0x0800 or len(data) < off + 20:
        return None
    ihl = (data[off] & 0x0F) * 4
    total_len = struct.unpack("!H", data[off + 2:off + 4])[0]
    frag = struct.unpack("!H", data[off + 6:off + 8])[0] & 0x1FFF
    proto = data[off + 9]
    src, dst = socket.inet_ntoa(data[off + 12:off + 16]), socket.inet_ntoa(data[off + 16:off + 20])
    l4 = off + ihl
    rec = {"proto": proto, "src": src, "dst": dst, "sport": 0, "dport": 0, "flags": 0,
           "payload": max(0, total_len - ihl), "icmp_type": -1, "icmp_code": -1, "icmp_id": -1, "icmp_seq": -1}
    if frag:  # non-first fragment: no L4 header
        return rec
    if proto == 6 and len(data) >= l4 + 20:
        rec["sport"], rec["dport"] = struct.unpack("!HH", data[l4:l4 + 4])
        doff = (data[l4 + 12] >> 4) * 4
        rec["flags"] = data[l4 + 13]
        rec["payload"] = max(0, total_len - ihl - doff)
    elif proto == 17 and len(data) >= l4 + 8:
        rec["sport"], rec["dport"] = struct.unpack("!HH", data[l4:l4 + 4])
        rec["payload"] = max(0, total_len - ihl - 8)
    elif proto == 1 and len(data) >= l4 + 8:
        rec["payload"] = max(0, total_len - ihl - 8)
        rec["icmp_type"], rec["icmp_code"] = data[l4], data[l4 + 1]
        if data[l4] in ICMP_ECHO:  # id/seq exist only for echo request/reply
            rec["icmp_id"], rec["icmp_seq"] = struct.unpack("!HH", data[l4 + 4:l4 + 8])
    return rec


def port_category(port):
    if port == 0:
        return 0
    if port < 1024:
        return 1
    if port <= 49151:
        return 2
    return 3


class Flow:
    __slots__ = ("key", "src", "sport", "dst", "dport", "proto", "ts", "dirs", "lens",
                 "payload", "flags", "fin_dirs", "rst", "closing", "icmp")

    def __init__(self, key, pkt):
        self.key = key
        self.src, self.sport, self.dst, self.dport = pkt["src"], pkt["sport"], pkt["dst"], pkt["dport"]
        self.proto = pkt["proto"]
        self.ts, self.dirs, self.lens = [], [], []   # ponytail: per-packet lists; stream stats if RAM matters
        self.payload = [0, 0]
        self.flags = {"syn": 0, "ack": 0, "fin": 0, "rst": 0, "psh": 0}
        self.fin_dirs, self.rst = set(), False
        # [type, code, id, seq_first, seq_last] of an ICMP flow; type/code are the first packet's
        self.icmp = [pkt.get("icmp_type", -1), pkt.get("icmp_code", -1), pkt.get("icmp_id", -1), -1, -1]
        self.closing = False  # FIN seen from both sides; held open for the final ACK (schema 0.1.1)

    def add(self, ts, pkt, length):
        fwd = pkt["src"] == self.src and pkt["sport"] == self.sport
        d = 0 if fwd else 1
        self.ts.append(ts); self.dirs.append(d); self.lens.append(length)
        self.payload[d] += pkt["payload"]
        if pkt.get("icmp_seq", -1) >= 0:
            self.icmp[3] = self.icmp[3] if self.icmp[3] >= 0 else pkt["icmp_seq"]
            self.icmp[4] = pkt["icmp_seq"]
        f = pkt["flags"]
        if f & TCP_SYN: self.flags["syn"] += 1
        if f & TCP_ACK: self.flags["ack"] += 1
        if f & TCP_FIN: self.flags["fin"] += 1; self.fin_dirs.add(d)
        if f & TCP_RST: self.flags["rst"] += 1; self.rst = True
        if f & TCP_PSH: self.flags["psh"] += 1

    def fin_closed(self):
        return len(self.fin_dirs) == 2

    def record(self, flow_id, reason):
        ts, dirs, lens = self.ts, self.dirs, self.lens
        iats = [b - a for a, b in zip(ts, ts[1:])]
        fwd_ts = [t for t, d in zip(ts, dirs) if d == 0]
        bwd_ts = [t for t, d in zip(ts, dirs) if d == 1]

        def mean(xs): return round(statistics.fmean(xs), 6) if xs else 0.0
        def std(xs): return round(statistics.pstdev(xs), 6) if len(xs) > 1 else 0.0
        def iat_mean(t): return mean([b - a for a, b in zip(t, t[1:])])

        return {
            "flow_id": flow_id, "ip_a": self.src, "port_a": self.sport, "ip_b": self.dst, "port_b": self.dport,
            "start_ts": round(ts[0], 6), "end_ts": round(ts[-1], 6), "proto": self.proto,
            "duration": round(ts[-1] - ts[0], 6),
            "fwd_pkts": dirs.count(0), "bwd_pkts": dirs.count(1),
            "fwd_bytes": sum(l for l, d in zip(lens, dirs) if d == 0),
            "bwd_bytes": sum(l for l, d in zip(lens, dirs) if d == 1),
            "fwd_payload_bytes": self.payload[0], "bwd_payload_bytes": self.payload[1],
            "pkt_len_mean": mean(lens), "pkt_len_std": std(lens), "pkt_len_min": min(lens), "pkt_len_max": max(lens),
            "iat_mean": mean(iats), "iat_std": std(iats),
            "iat_min": round(min(iats), 6) if iats else 0.0, "iat_max": round(max(iats), 6) if iats else 0.0,
            "fwd_iat_mean": iat_mean(fwd_ts), "bwd_iat_mean": iat_mean(bwd_ts),
            "syn_cnt": self.flags["syn"], "ack_cnt": self.flags["ack"], "fin_cnt": self.flags["fin"],
            "rst_cnt": self.flags["rst"], "psh_cnt": self.flags["psh"],
            "direction_changes": sum(1 for a, b in zip(dirs, dirs[1:]) if a != b),
            "dst_port_category": port_category(self.dport),
            "icmp_type": self.icmp[0], "icmp_code": self.icmp[1], "icmp_id": self.icmp[2],
            "icmp_seq_first": self.icmp[3], "icmp_seq_last": self.icmp[4],
            "expiry_reason": reason,
        }


class FlowTable:
    def __init__(self, timeout=120.0, icmp_keying=True):
        # icmp_keying=False reproduces schema 0.1.x (ICMP keyed by IP pair only); timebins uses it
        # to re-assemble flows of a 0.1.x flows.csv.
        self.timeout, self.active, self.records, self.next_id = timeout, {}, [], 0
        self.icmp_keying = icmp_keying

    def key_of(self, pkt):
        a, b = (pkt["src"], pkt["sport"]), (pkt["dst"], pkt["dport"])
        key = (pkt["proto"],) + (a + b if a <= b else b + a)
        if pkt["proto"] == 1 and self.icmp_keying:  # schema 0.2.0 ICMP rule
            t = pkt.get("icmp_type", -1)
            key += (("echo", pkt["icmp_id"]) if t in ICMP_ECHO else (t, pkt.get("icmp_code", -1)))
        return key

    def _emit(self, key, reason):
        flow = self.active.pop(key)
        self.records.append(flow.record(self.next_id, reason))
        self.next_id += 1

    def add(self, ts, pkt, length):
        key = self.key_of(pkt)
        flow = self.active.get(key)
        if flow is not None and ts - flow.ts[-1] > self.timeout:
            self._emit(key, "fin" if flow.closing else "idle")
            flow = None
        elif flow is not None and flow.closing and pkt["flags"] & TCP_SYN:
            self._emit(key, "fin")  # a new handshake on the same 5-tuple ends the held flow
            flow = None
        if flow is None:
            flow = self.active[key] = Flow(key, pkt)
        flow.add(ts, pkt, length)
        if flow.rst:
            self._emit(key, "rst")
        elif flow.fin_closed():
            flow.closing = True  # wait for the final ACK; emitted on next SYN, idle timeout or flush

    def flush(self):
        for key in sorted(self.active, key=lambda k: self.active[k].ts[0]):
            self._emit(key, "fin" if self.active[key].closing else "eof")
        return self.records


def extract(pcap_path, csv_path, timeout=120.0, icmp_keying=True):
    table = FlowTable(timeout, icmp_keying)
    counts = {"packets": 0, "ipv4": 0, "arp": 0, "other": 0, "tcp": 0, "udp": 0, "icmp": 0}
    for ts, linktype, data, origlen in read_pcap(pcap_path):
        counts["packets"] += 1
        pkt = parse_packet(linktype, data)
        if pkt is None:
            counts["other"] += 1
            continue
        counts["arp" if pkt["proto"] == 2054 else "ipv4"] += 1
        counts[{6: "tcp", 17: "udp", 1: "icmp"}.get(pkt["proto"], "other")] += 1 if pkt["proto"] in (1, 6, 17) else 0
        table.add(ts, pkt, origlen)
    records = table.flush()
    with open(csv_path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(records)
    return {"extractor_version": __version__, "schema_version": SCHEMA["version"],
            "flow_timeout_s": timeout, "flows": len(records), **counts}


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tmo = float(sys.argv[sys.argv.index("--timeout") + 1]) if "--timeout" in sys.argv else 120.0
    print(json.dumps(extract(sys.argv[1], sys.argv[2], tmo), indent=2))
