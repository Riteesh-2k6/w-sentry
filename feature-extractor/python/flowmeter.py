"""Reference flow feature extractor (schema iotv2-flow, see ../schema/). Stdlib only.

Reads a libpcap file (Ethernet, Linux cooked v1/v2), assembles bidirectional flows and
writes one CSV row per flow in schema field order. The same assembler is meant to run
on live packets later (feed `FlowTable.add` from a raw socket); offline and live paths
share this code on purpose (ADR-002, ADR-006).

Memory is bounded by the flows open at one time, not by the capture: idle flows leave the table as
capture time advances and are spilled to a temporary on-disk SQLite table, which is read back in
flow_id order to write the CSV (flow_id order depends on packets that come after a flow ended).

Usage: python flowmeter.py IN.pcap OUT.csv [--timeout 120] [--max-open-flows 1000000] [--progress N]
Prints a JSON summary (packet counts, flow count, versions) on stdout.
"""
import argparse
import json
import socket
import sqlite3
import statistics
import struct
import sys
from array import array
from collections import OrderedDict
from pathlib import Path

__version__ = "0.2.0"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "flow_schema_v0.2.0.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text())
FIELDS = [f["name"] for f in SCHEMA["fields"]]

LINKTYPE_ETHERNET, LINKTYPE_SLL, LINKTYPE_SLL2 = 1, 113, 276
ICMP_ECHO = (0, 8)  # echo reply, echo request
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10
# seconds a timestamp may run behind the newest one before an eagerly expired flow could differ
REORDER_SLACK = 10.0
MAX_OPEN_FLOWS = 1_000_000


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
                 "payload", "flags", "fin_dirs", "rst", "closing", "icmp", "created")

    def __init__(self, key, pkt, created=0):
        self.key, self.created = key, created   # created: index of the flow's first packet
        self.src, self.sport, self.dst, self.dport = pkt["src"], pkt["sport"], pkt["dst"], pkt["dport"]
        self.proto = pkt["proto"]
        # ponytail: 13 bytes per packet of an open flow; running exact statistics if one flow ever outgrows RAM
        self.ts, self.dirs, self.lens = array("d"), bytearray(), array("I")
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

    def record(self):
        """Schema fields except flow_id and expiry_reason."""
        ts, dirs, lens = self.ts, self.dirs, self.lens
        iats = [b - a for a, b in zip(ts, ts[1:])]
        fwd_ts = [t for t, d in zip(ts, dirs) if d == 0]
        bwd_ts = [t for t, d in zip(ts, dirs) if d == 1]

        def mean(xs): return round(statistics.fmean(xs), 6) if xs else 0.0
        def std(xs):
            if len(xs) == 2:  # same correctly rounded value as pstdev, without its Fraction arithmetic
                return round(abs(xs[0] - xs[1]) / 2, 6)
            return round(statistics.pstdev(xs), 6) if len(xs) > 2 else 0.0
        def iat_mean(t): return mean([b - a for a, b in zip(t, t[1:])])

        return {
            "ip_a": self.src, "port_a": self.sport, "ip_b": self.dst, "port_b": self.dport,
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
        }


class FlowTable:
    """Open flows in least-recently-seen order; ended flows go to a disk-backed spill table.

    add() every packet, then read results() once. flow_id is the rank of (the packet that ended the
    flow by RST, a new SYN or reuse of its key after the timeout), then the never-ended flows by
    first timestamp: the order of an assembler that keeps every idle flow until its key returns."""

    def __init__(self, timeout=120.0, icmp_keying=True, max_open_flows=MAX_OPEN_FLOWS):
        # icmp_keying=False reproduces schema 0.1.x (ICMP keyed by IP pair only); timebins uses it
        # to re-assemble flows of a 0.1.x flows.csv.
        self.timeout, self.active = timeout, OrderedDict()
        self.icmp_keying, self.max_open = icmp_keying, max_open_flows
        self.packets, self.now = 0, float("-inf")
        self.flows = self.peak_open = self.forced = self.late = 0
        self.buf = []
        self.db = sqlite3.connect("")  # private temporary database, on disk once it outgrows the cache
        self.db.execute("CREATE TABLE f(key TEXT, created INT, ended INT, sub INT, first_ts REAL, row TEXT, reason TEXT)")

    def key_of(self, pkt):
        a, b = (pkt["src"], pkt["sport"]), (pkt["dst"], pkt["dport"])
        key = (pkt["proto"],) + (a + b if a <= b else b + a)
        if pkt["proto"] == 1 and self.icmp_keying:  # schema 0.2.0 ICMP rule
            t = pkt.get("icmp_type", -1)
            key += (("echo", pkt["icmp_id"]) if t in ICMP_ECHO else (t, pkt.get("icmp_code", -1)))
        return key

    def _emit(self, key, reason=None, ended=None, sub=0):
        """ended: index of the packet that ended the flow; None for expiry and end of capture."""
        flow = self.active.pop(key)
        rec = flow.record()
        self.buf.append((repr(key), flow.created, ended, sub, flow.ts[0], ",".join(map(str, rec.values())),
                         reason or ("fin" if flow.closing else None)))
        self.flows += 1
        if len(self.buf) >= 10000:
            self._spill()

    def _spill(self):
        self.db.executemany("INSERT INTO f VALUES (?,?,?,?,?,?,?)", self.buf)
        self.buf.clear()

    def add(self, ts, pkt, length):
        """Assign one packet; returns the Flow it joined."""
        self.packets += 1
        now = self.packets
        if ts > self.now:
            self.now = ts
        elif ts < self.now - REORDER_SLACK:
            self.late += 1
        horizon = self.now - self.timeout - REORDER_SLACK
        while self.active:
            oldest = next(iter(self.active))
            if self.active[oldest].ts[-1] >= horizon:
                break
            self._emit(oldest)
        key = self.key_of(pkt)
        flow = self.active.get(key)
        if flow is not None and ts - flow.ts[-1] > self.timeout:
            self._emit(key, "fin" if flow.closing else "idle", now)
            flow = None
        elif flow is not None and flow.closing and pkt["flags"] & TCP_SYN:
            self._emit(key, "fin", now)  # a new handshake on the same 5-tuple ends the held flow
            flow = None
        if flow is None:
            if len(self.active) >= self.max_open:
                if not self.forced:
                    print(f"warning: more than {self.max_open} open flows; expiring the least recently seen "
                          "early (flow boundaries may differ from an unlimited run)", file=sys.stderr)
                self.forced += 1
                self._emit(next(iter(self.active)))
            flow = self.active[key] = Flow(key, pkt, now)
            self.peak_open = max(self.peak_open, len(self.active))
        else:
            self.active.move_to_end(key)
        flow.add(ts, pkt, length)
        if flow.rst:
            self._emit(key, "rst", now, 1)
        elif flow.fin_closed():
            flow.closing = True  # wait for the final ACK; emitted on next SYN, idle timeout or end
        return flow

    def results(self):
        """End the capture; yield (flow_id, created, csv_middle, expiry_reason) in flow_id order."""
        while self.active:
            self._emit(next(iter(self.active)))
        self._spill()
        # A flow that expired unended takes the position of the packet that reused its key, if any.
        query = """SELECT created, row, COALESCE(reason, CASE WHEN nxt IS NULL THEN 'eof' ELSE 'idle' END)
                   FROM (SELECT *, LEAD(created) OVER (PARTITION BY key ORDER BY created) AS nxt FROM f)
                   ORDER BY ended IS NULL AND nxt IS NULL,
                            COALESCE(ended, nxt, first_ts),
                            CASE WHEN ended IS NULL AND nxt IS NULL THEN created ELSE sub END"""
        for flow_id, (created, row, reason) in enumerate(self.db.execute(query)):
            yield flow_id, created, row, reason


def is_ipv6(linktype, data):
    off = {LINKTYPE_ETHERNET: 12, LINKTYPE_SLL: 14, LINKTYPE_SLL2: 0}.get(linktype)
    if off is None:
        return False
    if linktype == LINKTYPE_ETHERNET and data[12:14] == b"\x81\x00":
        off = 16
    return data[off:off + 2] == b"\x86\xdd"


def extract(pcap_path, csv_path, timeout=120.0, icmp_keying=True, max_open_flows=MAX_OPEN_FLOWS, progress=0):
    table = FlowTable(timeout, icmp_keying, max_open_flows)
    counts = {"packets": 0, "ipv4": 0, "arp": 0, "other": 0, "tcp": 0, "udp": 0, "icmp": 0, "ipv6": 0}
    for ts, linktype, data, origlen in read_pcap(pcap_path):
        counts["packets"] += 1
        if progress and counts["packets"] % progress == 0:
            print(f"packets={counts['packets']} flows={table.flows} open_flows={len(table.active)}",
                  file=sys.stderr, flush=True)
        pkt = parse_packet(linktype, data)
        if pkt is None:
            counts["other"] += 1
            counts["ipv6"] += is_ipv6(linktype, data)  # subset of "other": skipped, not modelled
            continue
        counts["arp" if pkt["proto"] == 2054 else "ipv4"] += 1
        counts[{6: "tcp", 17: "udp", 1: "icmp"}.get(pkt["proto"], "other")] += 1 if pkt["proto"] in (1, 6, 17) else 0
        table.add(ts, pkt, origlen)
    flows = 0
    with open(csv_path, "w", newline="") as fh:
        fh.write(",".join(FIELDS) + "\n")  # no field can contain a comma or quote
        for flow_id, _, row, reason in table.results():
            fh.write(f"{flow_id},{row},{reason}\n")
            flows += 1
    if table.late:
        print(f"warning: {table.late} packets more than {REORDER_SLACK:g} s out of time order; "
              "flows around them may be split", file=sys.stderr)
    return {"extractor_version": __version__, "schema_version": SCHEMA["version"],
            "flow_timeout_s": timeout, "flows": flows, **counts, "peak_open_flows": table.peak_open,
            "forced_evictions": table.forced, "late_packets": table.late}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("csv")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--max-open-flows", type=int, default=MAX_OPEN_FLOWS)
    ap.add_argument("--progress", type=int, default=0, metavar="N", help="report to stderr every N packets")
    a = ap.parse_args()
    print(json.dumps(extract(a.pcap, a.csv, a.timeout, max_open_flows=a.max_open_flows, progress=a.progress), indent=2))
