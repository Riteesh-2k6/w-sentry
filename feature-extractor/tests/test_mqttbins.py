"""MQTT parser and per-bin counts on hand-built packets (no capture needed)."""
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
import mqttbins as M  # noqa: E402

DEV, BROKER = "10.10.1.11", "10.10.2.10"
INV = {DEV: "temp-sensor-01"}


def s(t):
    return len(t).to_bytes(2, "big") + t.encode()


def pkt(kind, body, flags=0):
    n, out = len(body), b""
    while True:
        n, d = n >> 7, n & 127
        out += bytes([d | (128 if n else 0)])
        if not n:
            return bytes([kind << 4 | flags]) + out + body


def connect(cid, level=4):
    return pkt(1, s("MQTT") + bytes([level, 2, 0, 10]) + (b"\0" if level == 5 else b"") + s(cid))


def publish(t):
    return pkt(3, s(t) + b"{}")


def subscribe(*ts, level=4):
    return pkt(8, b"\0\1" + (b"\0" if level == 5 else b"") + b"".join(s(t) + b"\0" for t in ts), 2)


def frame(up, seq, payload=b"", flags=0x18, port=1883, pad=b""):
    a, b = (DEV, BROKER) if up else (BROKER, DEV)
    sp, dp = (40000, port) if up else (port, 40000)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, socket.inet_aton(a), socket.inet_aton(b))
    mac = b"\x02\x42" + socket.inet_aton(a)  # as Docker: the MAC contains the address
    return mac + mac + b"\x08\0" + ip + struct.pack("!HHIIBBHHH", sp, dp, seq, 0, 0x50, flags, 0, 0, 0) + payload + pad


def run(tmp_path, frames):
    f = tmp_path / "x.pcap"
    f.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
                  + b"".join(struct.pack("<IIII", 100 + int(t), int(t % 1 * 1e6), len(d), len(d)) + d for t, d in frames))
    return list(M.events(f))


def bins(evs, bin_s=2.0):
    return M.device_bins(evs, INV, 100.0, bin_s)


def test_counts_and_namespace(tmp_path):
    data = connect("temp-sensor-01") + publish("home/temp-sensor-01/telemetry") + subscribe("admin/#", "home/temp-sensor-01/cmd")
    b = bins(run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, data)),
                            (0.2, frame(False, 5, pkt(2, b"\0\0") + pkt(9, b"\0\1\0\0"))),
                            (2.5, frame(True, 10 + len(data), publish("home/temp-sensor-01/telemetry")))]))
    assert b["temp-sensor-01", 0] == {"mqtt_visible": 1, "mqtt_connects": 1, "mqtt_refused": 0, "mqtt_publishes": 1, "mqtt_subscribes": 2,
                                      "mqtt_topics": 3, "mqtt_wildcards": 1, "mqtt_topics_new": 3, "mqtt_outside_ns": 1, "mqtt_id_mismatch": 0}
    assert b["temp-sensor-01", 1]["mqtt_topics_new"] == 0 and b["temp-sensor-01", 1]["mqtt_outside_ns"] == 0


def test_split_over_segments_and_retransmission(tmp_path):
    """A forbidden topic cut in half, with the first half sent twice, is still one violation."""
    p = publish("admin/config")
    evs = run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, p[:7])), (0.2, frame(True, 10, p[:7])), (0.3, frame(True, 17, p[7:]))])
    assert [(e[4], e[5]) for e in evs] == [(M.PUBLISH, "admin/config")]


def test_sequence_wraparound(tmp_path):
    p = publish("admin/config")
    start = 2**32 - 4
    evs = run(tmp_path, [(0, frame(True, start - 1, flags=2)), (0.1, frame(True, start, p[:7])), (0.2, frame(True, 3, p[7:]))])
    assert [e[5] for e in evs] == ["admin/config"]


def test_spoofed_client_id_does_not_grant_its_namespace(tmp_path):
    """The broker's %c ACL would accept this; the gateway knows which address is which device."""
    b = bins(run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, connect("smart-plug-01") + publish("home/smart-plug-01/cmd")))]))
    assert b["temp-sensor-01", 0]["mqtt_outside_ns"] == 1 and b["temp-sensor-01", 0]["mqtt_id_mismatch"] == 1


def test_prefix_is_not_a_substring_match():
    assert M.allowed("home/temp-sensor-01/#", "temp-sensor-01", 1883)
    for t in ("home/temp-sensor-011/x", "home/#", "#", "home/+/cmd", "x/home/temp-sensor-01/a", "ops/x"):
        assert not M.allowed(t, "temp-sensor-01", 1883), t
    assert M.allowed("ops/x", "temp-sensor-01", 1884)


def test_mqtt5_and_refusals(tmp_path):
    data = connect("temp-sensor-01", 5) + subscribe("admin/#", level=5)
    b = bins(run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, data)),
                            (0.2, frame(False, 5, pkt(2, b"\0\x87\0") + pkt(9, b"\0\1\0\x87")))]))
    assert b["temp-sensor-01", 0]["mqtt_refused"] == 2 and b["temp-sensor-01", 0]["mqtt_outside_ns"] == 1


def test_hostile_and_foreign_bytes_yield_nothing(tmp_path):
    for bad in (b"\x16\x03\x01\x02\x00" + b"\x80" * 40, b"\x30\xff\xff\xff\xff\xff", b"\x30\x05\xff\xff", b"\x00" * 20, b"\x10\x02\x00\x09"):
        run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, bad))])  # must not raise
    lost = run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 500, publish("admin/config")))])
    assert lost == []  # gap: no guess about framing
    assert run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, b"", 0x10, pad=b"\x30\x03\0\1a\0"))]) == []  # Ethernet padding


def test_facts(tmp_path):
    f = list(M.facts(run(tmp_path, [(0, frame(True, 9, flags=2)), (0.1, frame(True, 10, connect("temp-sensor-01") * 12 + publish("admin/config")))]), INV))
    assert f[0]["protocol"] == {"mqtt_topic_violation": {"operation": "publish", "topic": "admin/config"}} and f[-1]["protocol"] == {"mqtt_connect_rate": 12.0}
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "gateway/policy"))
    assert "admin" not in str(f)  # the topic itself is not passed on
