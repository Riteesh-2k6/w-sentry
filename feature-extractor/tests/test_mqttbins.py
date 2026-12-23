"""MQTT parser, per-bin counts and policy facts on hand-built TCP conversations (no capture needed)."""
import socket
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
import mqttbins as M  # noqa: E402

DEV, OTHER, BROKER = "10.10.1.11", "10.10.1.12", "10.10.2.10"
INV = {DEV: "temp-sensor-01", OTHER: "smart-plug-01", BROKER: "broker"}
OWN, FOREIGN = "home/temp-sensor-01/t", "home/plc-01/cmd"
FIN, SYN, RST, ACK = 1, 2, 4, 16


def s(t):
    return len(t).to_bytes(2, "big") + t.encode()


def pkt(kind, body, flags=0):
    n, out = len(body), b""
    while True:
        n, d = n >> 7, n & 127
        out += bytes([d | (128 if n else 0)])
        if not n:
            return bytes([kind << 4 | flags]) + out + body


def connect(cid="temp-sensor-01", level=4, will=None, user=None):
    v5 = b"\0" if level == 5 else b""
    return pkt(1, s("MQTT") + bytes([level, 2 | (4 if will else 0) | (128 if user else 0), 0, 10]) + v5 + s(cid)
               + (v5 + s(will) + s("bye") if will else b"") + (s(user) if user else b""))


def publish(t, payload=b"{}", props=b"", qos=0):
    return pkt(3, s(t) + (b"\0\7" if qos else b"") + props + payload, qos << 1)


def subscribe(*ts, level=4):
    return pkt(8, b"\0\1" + (b"\0" if level == 5 else b"") + b"".join(s(t) + b"\0" for t in ts), 2)


CONNACK_OK = pkt(2, b"\0\0")


class Wire:
    """One TCP connection as the gateway sees it. Every method appends frames; time moves 10 ms per frame."""

    def __init__(self, src=DEV, sport=40000, port=1883, t=100.0, isn=9, frames=None):
        self.src, self.sport, self.port, self.t = src, sport, port, t
        self.c, self.b, self.frames = isn, 5000, [] if frames is None else frames

    def raw(self, up, seq, payload=b"", flags=ACK, ack=0, pad=b"", mf=0):
        a, b = (self.src, BROKER) if up else (BROKER, self.src)
        sp, dp = (self.sport, self.port) if up else (self.port, self.sport)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, mf, 64, 6, 0, socket.inet_aton(a), socket.inet_aton(b))
        mac = b"\x02\x42" + socket.inet_aton(a)  # as Docker: the MAC contains the address
        self.frames.append((self.t, mac + mac + b"\x08\0" + ip + struct.pack("!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 0, 0, 0) + payload + pad))
        self.t += 0.01
        return self

    def open(self):
        self.raw(True, self.c, flags=SYN).raw(False, self.b, flags=SYN | ACK, ack=self.c + 1)
        self.c, self.b = self.c + 1, self.b + 1
        return self

    def ack(self):
        return self.raw(False, self.b, ack=self.c)

    def up(self, data, acked=True, **k):
        self.raw(True, self.c, data, ack=self.b, **k)
        self.c += len(data)
        return self.ack() if acked else self

    def down(self, data):
        self.raw(False, self.b, data, ack=self.c)
        self.b += len(data)
        return self

    def session(self, **k):
        return self.open().up(connect(**k)).down(CONNACK_OK)


@pytest.fixture
def events(tmp_path):
    def run(*wires):
        frames = sorted((f for fs in {id(w.frames): w.frames for w in wires}.values() for f in fs), key=lambda f: f[0])
        p = tmp_path / "x.pcap"
        p.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
                      + b"".join(struct.pack("<IIII", int(t), round(t % 1 * 1e6), len(d), len(d)) + d for t, d in frames))
        return list(M.events(p))
    return run


@pytest.fixture
def facts(events):
    """[(device, 'violation' operation | 'unreadable')]; CONNECT rates are left out."""
    def run(*wires):
        out = []
        for f in M.facts(events(*wires), INV):
            p = f["protocol"]
            if "mqtt_topic_violation" in p:
                out.append((f["device_id"], p["mqtt_topic_violation"]["operation"]))
            elif "mqtt_unreadable" in p:
                out.append((f["device_id"], "unreadable"))
        return out
    return run


def used(evs):
    return [(e.kind, e.detail) for e in evs if e.up and e.kind in (M.PUBLISH, M.SUBSCRIBE)]


CAUGHT, BLIND = [("temp-sensor-01", "publish")], [("temp-sensor-01", "unreadable")]


# ---- features ---------------------------------------------------------------------
def test_counts_and_namespace(events):
    w = Wire(t=100.0).session().up(publish(OWN)).up(subscribe("admin/#", "home/temp-sensor-01/cmd")).down(pkt(9, b"\0\1\0\0"))
    w.t = 102.5
    b = M.device_bins(events(w.up(publish(OWN))), INV, 100.0, 2.0)
    assert b["temp-sensor-01", 0] == {"mqtt_visible": 1, "mqtt_connects": 1, "mqtt_refused": 0, "mqtt_publishes": 1, "mqtt_subscribes": 2,
                                      "mqtt_topics": 3, "mqtt_wildcards": 1, "mqtt_topics_new": 3, "mqtt_outside_ns": 1, "mqtt_id_mismatch": 0}
    assert b["temp-sensor-01", 1]["mqtt_topics_new"] == 0 and b["temp-sensor-01", 1]["mqtt_outside_ns"] == 0


def test_mqtt5_and_refusals(events):
    w = Wire().open().up(connect(level=5)).down(pkt(2, b"\0\x87\0")).up(subscribe("admin/#", level=5)).down(pkt(9, b"\0\1\0\x87"))
    b = M.device_bins(events(w), INV, 100.0, 2.0)
    assert b["temp-sensor-01", 0]["mqtt_refused"] == 2 and b["temp-sensor-01", 0]["mqtt_outside_ns"] == 1


def test_event_time_is_the_time_of_the_packet_not_of_its_acknowledgement(events):
    w = Wire().session()
    w.t = 101.99
    w.up(publish(OWN), acked=False)
    w.t = 102.03
    assert [e.ts for e in events(w.ack()) if e.kind == M.PUBLISH] == [pytest.approx(101.99)]


def test_spoofed_client_id_does_not_grant_its_namespace(events, facts):
    """The broker's %c ACL would accept this; the gateway knows which address is which device."""
    w = Wire().session(cid="smart-plug-01").up(publish("home/smart-plug-01/cmd"))
    b = M.device_bins(events(w), INV, 100.0, 2.0)["temp-sensor-01", 0]
    assert b["mqtt_outside_ns"] == 1 and b["mqtt_id_mismatch"] == 1 and facts(w) == CAUGHT


def test_namespace():
    for t in ("home/temp-sensor-01/#", "home/temp-sensor-01/a", "home/temp-sensor-01"):   # the ACL home/<id>/# covers home/<id> itself
        assert M.allowed(t, "temp-sensor-01", 1883), t
    for t in ("home/temp-sensor-011/x", "home/#", "#", "home/+/cmd", "x/home/temp-sensor-01/a", "ops/x", "", "$SYS/#"):
        assert not M.allowed(t, "temp-sensor-01", 1883), t
    assert M.allowed("ops/x", "temp-sensor-01", 1884, "operator")
    assert not M.allowed("ops/x", "temp-sensor-01", 1884) and not M.allowed("ops/x", "temp-sensor-01", 1884, "admin")
    assert not M.allowed("ops/x", "temp-sensor-01", 1883, "operator")          # that listener checks no password
    assert not M.allowed("home/None/x", None, 1883)


# ---- what the broker accepted is what counts ----------------------------------------
def test_violations_are_caught(facts):
    assert facts(Wire().session().up(publish(FOREIGN))) == CAUGHT
    assert facts(Wire().session().up(subscribe("#"))) == [("temp-sensor-01", "subscribe")]
    assert facts(Wire().session(will=FOREIGN)) == CAUGHT                       # the broker would publish it later
    assert facts(Wire().session(level=0x84).up(publish(FOREIGN))) == CAUGHT    # bridge flag of Mosquitto
    assert facts(Wire(port=1884).session(user="operator").up(publish("ops/a"))) == []
    assert facts(Wire(port=1884).session(user="admin").up(publish("ops/a"))) == CAUGHT
    assert facts(Wire(isn=0xFFFFFFF0).session().up(publish(FOREIGN))) == CAUGHT  # sequence numbers wrap


def test_everything_sent_before_the_connack_still_counts(facts):
    w = Wire().open().up(connect() + publish(FOREIGN))
    assert facts(w) == []
    assert facts(w.down(CONNACK_OK)) == CAUGHT
    assert facts(Wire().open().up(connect() + publish(FOREIGN)).down(pkt(2, b"\0\5"))) == []      # refused: never in effect


def test_split_reordered_and_repeated_segments(events, facts):
    p = publish(FOREIGN)
    w = Wire().session()
    w.raw(True, w.c + 7, p[7:]).raw(True, w.c, p[:7]).raw(True, w.c, p[:7])    # out of order, first half twice
    w.c += len(p)
    assert used(events(w.ack())) == [(M.PUBLISH, FOREIGN)] and facts(w) == CAUGHT
    assert used(events(w.raw(True, w.c - len(p), p).ack())) == [(M.PUBLISH, FOREIGN)]   # retransmitted after the ACK


def test_large_own_publish_does_not_hide_what_follows(events, facts):
    big, w = publish(OWN, b"A" * 300_000), Wire().session()
    for i in range(0, len(big), 1400):
        w.up(big[i:i + 1400])
    assert facts(w.up(publish(FOREIGN))) == CAUGHT and used(events(w)) == [(M.PUBLISH, OWN), (M.PUBLISH, FOREIGN)]


def test_decoys_the_broker_ignores_do_not_hide_the_stream(facts):
    w = Wire().session()
    w.raw(True, w.c + 0x70000000, flags=SYN)                                   # second SYN on the connection
    w.raw(True, w.c + 0x10000000, b"junk").raw(True, w.c + 99, flags=RST)
    assert facts(w.ack().up(publish(FOREIGN))) == CAUGHT


def test_publish_and_reset_before_the_acknowledgement(facts):
    w = Wire().session().up(publish(FOREIGN), acked=False)
    assert facts(w) == [] and facts(w.raw(True, w.c, flags=RST)) == CAUGHT
    w = Wire().open().up(connect() + publish(FOREIGN), acked=False)
    assert facts(w.raw(True, w.c, flags=RST)) == BLIND                         # accepted or not: not known
    a = Wire().session()                                                       # decoy bytes and a decoy reset, then the real ones
    a.up(publish("home/temp-sensor-01/x"), acked=False).raw(True, a.c, flags=RST)
    p = publish("home/plc-01/xxxxxxxxx")
    assert facts(a.raw(True, a.c - len(p), p).ack()) == BLIND


def test_forged_segments_frame_nobody(facts):
    f = Wire(sport=51001, isn=123456).up(publish(FOREIGN), acked=False)
    assert facts(f.raw(True, f.c, flags=RST)) == []
    f = Wire(sport=51000, isn=123456)
    assert facts(f.up(publish(FOREIGN), acked=False)) == []
    assert facts(f.raw(False, 0, flags=RST | ACK, ack=f.c)) == []              # what the broker answers
    w = Wire(isn=1000).session()                                               # into a live connection of the device
    w.raw(True, 77_000_000, publish(FOREIGN)).ack()
    assert facts(w.up(publish(OWN))) == []


def test_source_port_equal_to_a_broker_port(facts):
    w = Wire(sport=1884).session().down(publish("home/temp-sensor-01/x"))      # the broker's own PUBLISH is not a client's
    assert facts(w) == [] and facts(w.up(publish(FOREIGN))) == CAUGHT


# ---- MQTT 5 ---------------------------------------------------------------------------
def alias(n):
    return b"\x03\x23" + n.to_bytes(2, "big")


def test_topic_alias(facts):
    w = lambda: Wire().session(level=5)
    assert facts(w().up(publish(OWN, props=alias(1))).up(publish("", props=alias(1)))) == []
    assert facts(w().up(publish(FOREIGN, props=alias(1), qos=1)).up(publish("", props=alias(1), qos=1))) == CAUGHT * 2
    assert facts(w().up(publish("", props=alias(3)))) == BLIND                 # never defined
    props = b"\x01\0" + b"\x26" + s("k") + s("v") + b"\x23\0\1"                # other properties in front
    assert facts(w().up(publish(OWN, props=bytes([len(props)]) + props)).up(publish("", props=alias(1)))) == []


def test_shared_subscription(facts):
    assert facts(Wire().session(level=5).up(subscribe("$share/g/home/temp-sensor-01/#", level=5))) == []
    assert facts(Wire().session(level=5).up(subscribe("$share/g/home/#", level=5))) == [("temp-sensor-01", "subscribe")]


# ---- what cannot be read is reported ----------------------------------------------------
def gap(w):
    w.c += 50                                                                  # acknowledged bytes that the capture does not have
    return w.ack()


def fragment(w):
    p = publish(FOREIGN)
    w.raw(True, w.c, p[:4], mf=0x2000)                                         # the rest is in later IP fragments
    w.c += len(p)
    return w.ack()


def two_versions(w):
    a, b = publish("home/temp-sensor-01/x"), publish("home/plc-01/xxxxxxxxx")
    assert len(a) == len(b)
    return w.up(a, acked=False).raw(True, w.c - len(b), b).ack()


@pytest.mark.parametrize("broken", [gap, fragment, two_versions, lambda w: w.up(connect(user="operator")), lambda w: w.up(b"\x30\xff\xff\xff\xff\xff"),
                                    lambda w: w.up(b"\x30\x05\xff\xffabc"), lambda w: w.up(b"\0" * 20)],
                         ids=["gap", "fragment", "two versions", "second CONNECT", "bad length", "bad topic", "type 0"])
def test_lost_connection_is_reported_once_and_not_guessed_at(broken, facts):
    assert facts(broken(Wire().session()).up(publish(FOREIGN)).up(publish(FOREIGN))) == BLIND


def test_other_protocol_and_missing_connack_are_reported(facts):
    assert facts(Wire().open().up(b"\x16\x03\x01\x02\x00" + b"\x80" * 40)) == BLIND                   # TLS
    w = Wire().open().up(connect() + publish(FOREIGN))
    w.b += 4                                                                    # the CONNACK is not in the capture
    assert facts(w.raw(False, w.b, flags=FIN | ACK, ack=w.c)) == BLIND


def test_connection_older_than_the_capture_is_read_but_restricts_nobody(events, facts):
    w = Wire(isn=5000).up(publish(FOREIGN)).up(publish(FOREIGN))
    assert len(used(events(w))) == 2 and facts(w) == BLIND
    assert facts(w.up(b"x", acked=False)) == BLIND


def test_ethernet_padding_is_not_payload(events):
    w = Wire().session()
    assert used(events(w.raw(True, w.c, pad=b"\x30\x03\0\1a\0").ack())) == []


# ---- rates and memory --------------------------------------------------------------------
def test_connect_rate_is_known_at_the_connect_itself(events):
    ws = [Wire(sport=41000 + i, t=100.5 + i / 15).session() for i in range(12)]   # over a full second: no reset at 101.0
    ev = events(*ws)
    r = [(f["ts"], f["protocol"]["mqtt_connect_rate"]) for f in M.facts(ev, INV) if "mqtt_connect_rate" in f["protocol"]]
    assert [x for _, x in r] == [float(i + 1) for i in range(12)]
    assert r[-1][0] == pytest.approx(max(e.ts for e in ev if e.kind == M.CONNECT))
    late = Wire(sport=42000, t=110.0).session()
    assert list(M.facts(events(*ws, late), INV))[-1]["protocol"] == {"mqtt_connect_rate": 1.0}


def test_facts_name_no_topic_and_no_user(events):
    out = str(list(M.facts(events(Wire(port=1884).session(user="secretuser", will="will/x").up(publish("admin/config"))), INV)))
    assert "admin" not in out and "will/x" not in out and "secretuser" not in out


def test_state_is_bounded_and_live_connections_survive_a_flood(monkeypatch, facts, events):
    monkeypatch.setattr(M, "MAX_CONNECTIONS", 50)
    w = Wire(t=100.0).session()
    flood = [Wire(src=OTHER, sport=20000 + i, t=101 + i / 1000).raw(True, 5, b"x") for i in range(300)]
    syns = [Wire(src=OTHER, sport=30000 + i, t=102 + i / 1000).open() for i in range(300)]
    w.t = 105.0
    assert facts(w, *flood, *syns) == [] and facts(w.up(publish(FOREIGN)), *flood, *syns) == CAUGHT
    many = [Wire(src=OTHER, sport=21000 + i, t=103 + i / 100).session() for i in range(60)]
    w.t = 108.0
    assert ("temp-sensor-01", "unreadable") in facts(w, *many)                 # pushed out: said, not silent
