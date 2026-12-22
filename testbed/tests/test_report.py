"""The captured-at-gateway count ignores the attacker's own benign SYNs (kernel source ports)."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "orchestration"))
import report_attack_run as R  # noqa: E402


def syn(sport):
    ip = bytes([0x45, 0, 0, 40, 0, 1, 0, 0, 64, 6, 0, 0, 10, 10, 1, 66, 10, 10, 2, 10])
    frame = bytes(12) + b"\x08\x00" + ip + struct.pack(">HHIIBBHHH", sport, 1883, 1, 0, 0x50, 2, 8192, 0, 0)
    return struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame


def test_benign_syns_are_not_flood_packets(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + syn(2000) + syn(40000))
    assert R.wire_packets(p, "10.10.1.66", "10.10.2.10", "flood_tcp", [1024, 32767])[0] == 1
