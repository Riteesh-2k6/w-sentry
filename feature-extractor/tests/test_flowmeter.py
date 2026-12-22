"""Self-check for the reference extractor: builds a tiny Ethernet pcap in memory, runs the
extractor twice and asserts flow assembly, direction handling, TCP flag counting, the
schema 0.1.1 FIN hold (kept in 0.2.0) (final ACK joins the closed flow, a new SYN on the same 5-tuple starts
a new flow) and byte-identical reruns. Run: python feature-extractor/tests/test_flowmeter.py (or pytest)."""
import hashlib
import json
import socket
import struct
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import flowmeter  # noqa: E402


def ipv4(src, dst, proto, l4):
    total = 20 + len(l4)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + l4


def tcp(sport, dport, flags, payload=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 1024, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def eth(ip_pkt, eth_type=0x0800):
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack("!H", eth_type) + ip_pkt


def pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, frame in frames:
        sec, usec = int(ts), int(round((ts - int(ts)) * 1e6))
        out += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    return out


S, B = "10.10.1.11", "10.10.2.10"
frames = [
    (100.000, eth(ipv4(S, B, 6, tcp(40000, 1883, flowmeter.TCP_SYN)))),
    (100.010, eth(ipv4(B, S, 6, tcp(1883, 40000, flowmeter.TCP_SYN | flowmeter.TCP_ACK)))),
    (100.020, eth(ipv4(S, B, 6, tcp(40000, 1883, flowmeter.TCP_ACK)))),
    (100.500, eth(ipv4(S, B, 6, tcp(40000, 1883, flowmeter.TCP_PSH | flowmeter.TCP_ACK, b"x" * 30)))),
    (101.000, eth(ipv4(S, "10.10.1.1", 17, udp(5353, 53, b"q" * 12)))),
    (101.100, eth(ipv4(S, B, 6, tcp(40000, 1883, flowmeter.TCP_FIN | flowmeter.TCP_ACK)))),
    (101.110, eth(ipv4(B, S, 6, tcp(1883, 40000, flowmeter.TCP_FIN | flowmeter.TCP_ACK)))),
    (101.120, eth(ipv4(S, B, 6, tcp(40000, 1883, flowmeter.TCP_ACK)))),  # final ACK of the close
    (101.200, eth(ipv4(S, B, 6, tcp(40001, 1883, flowmeter.TCP_SYN)))),  # second flow, left open
    (101.300, eth(b"\x00\x01\x08\x00\x06\x04\x00\x01" + b"\x02" * 6 + socket.inet_aton(S)
                  + b"\x00" * 6 + socket.inet_aton("10.10.1.254"), eth_type=0x0806)),
    (101.500, eth(ipv4(S, B, 6, tcp(40000, 1883, flowmeter.TCP_SYN)))),  # port reuse: new flow
]


def run():
    with tempfile.TemporaryDirectory() as d:
        p, c1, c2 = Path(d, "t.pcap"), Path(d, "a.csv"), Path(d, "b.csv")
        p.write_bytes(pcap(frames))
        s1 = flowmeter.extract(p, c1)
        s2 = flowmeter.extract(p, c2)
        assert c1.read_bytes() == c2.read_bytes(), "extractor is not deterministic"
        assert s1["packets"] == 11 and s1["arp"] == 1 and s1["udp"] == 1 and s1["tcp"] == 9, s1
        assert s1["schema_version"] == flowmeter.__version__ == "0.2.0", s1
        rows = list(__import__("csv").DictReader(c1.open()))
        assert [r["flow_id"] for r in rows] == ["0", "1", "2", "3", "4"], rows
        f = rows[0]  # TCP flow closed by FIN from both sides, held so the final ACK joins it
        assert f["ip_a"] == S and f["port_b"] == "1883" and f["expiry_reason"] == "fin", f
        assert f["fwd_pkts"] == "5" and f["bwd_pkts"] == "2" and f["syn_cnt"] == "2" and f["fin_cnt"] == "2", f
        assert f["ack_cnt"] == "6" and f["fwd_payload_bytes"] == "30" and f["direction_changes"] == "4", f
        assert f["dst_port_category"] == "2", f
        assert abs(float(f["duration"]) - 1.12) < 1e-6, f
        assert rows[1]["proto"] == "17" and rows[1]["expiry_reason"] == "eof", rows[1]
        assert rows[2]["port_a"] == "40001" and rows[2]["expiry_reason"] == "eof", rows[2]
        assert rows[3]["proto"] == "2054", rows[3]
        r = rows[4]  # SYN on the reused 5-tuple ended the held flow and started this one
        assert r["port_a"] == "40000" and r["fwd_pkts"] == "1" and r["expiry_reason"] == "eof", r
        # a held flow that never sees another packet is still emitted as fin at flush
        with tempfile.TemporaryDirectory() as d2:
            p2, c3 = Path(d2, "u.pcap"), Path(d2, "u.csv")
            p2.write_bytes(pcap(frames[:-1]))
            flowmeter.extract(p2, c3)
            held = list(__import__("csv").DictReader(c3.open()))[0]  # flush orders by start_ts
            assert held["port_a"] == "40000" and held["expiry_reason"] == "fin" and held["fwd_pkts"] == "5", held
        print("flowmeter self-check passed", json.dumps(s1), hashlib.sha256(c1.read_bytes()).hexdigest()[:12])


def test_flowmeter():
    run()


if __name__ == "__main__":
    run()
