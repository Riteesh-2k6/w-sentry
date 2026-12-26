"""EXT-1: the Gotham adapter on small made-up captures."""
import json
import socket
import struct

import numpy as np
import pytest

from models.external import gotham as G

BENIGN = {"iotsim-pump": {"device_ip": ["192.168.20.9", "192.168.20.10"], "server_ip": ["192.168.4.1"], "label": "Benign"}}
RULES = [{"source_ip": "192.168.x.x", "destination_ip": "192.168.34.10", "label": "Merlin C&C Communication"},
         {"source_ip": "192.168.20.10", "destination_ip": "192.168.18.18", "protocol": "1", "label": "Merlin ICMP Flooding"},
         {"source_ip": "192.168.18.18", "destination_ip": "192.168.20.10", "protocol": "1", "label": "Merlin ICMP Flooding"},
         {"source_ip": "192.168.0.100", "destination_ip": "192.168.x.x", "source_port": 65148, "destination_port": 23, "label": "TCP Scan"},
         {"source_ip": "192.168.x.x", "destination_ip": "192.168.x.x", "label": "TCP Scan"}]


def frame(src, dst, proto, sport=1000, dport=80, flags=2):
    l4 = {1: struct.pack("!BBHHH", 8, 0, 0, 7, 1), 6: struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 80, flags, 0, 0, 0), 17: struct.pack("!HHHH", sport, dport, 8, 0)}[proto]
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(l4), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\0" * 12 + b"\x08\x00" + ip + l4


def capture(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in packets:
            f.write(struct.pack("<IIII", int(ts), round(ts % 1 * 1e6), len(data), len(data)) + data)


def test_name():
    assert G.device("iotsim-combined-cycle-tls-5_0-0_to_OpenvSwitch-14_5-0.pcap") == ("combined-cycle-tls", 5)


@pytest.mark.parametrize("packet,want", [
    (("192.168.20.10", "192.168.4.1", 17, 1, 2), "Benign"),            # its own server wins over the catch-all rule
    (("192.168.20.10", "192.168.34.10", 6, 1, 2), "Merlin C&C Communication"),
    (("192.168.20.10", "192.168.18.18", 1, 0, 0), "Merlin ICMP Flooding"),
    (("192.168.20.10", "192.168.18.18", 17, 1, 2), "unclear TCP Scan"),  # only the catch-all rule matches
    (("192.168.0.100", "192.168.20.10", 6, 65148, 23), "TCP Scan"),
    (("192.168.20.10", "8.8.8.8", 17, 1, 2), "Unknown")])
def test_label(packet, want):
    assert G.Rules(BENIGN["iotsim-pump"], "192.168.20.10", RULES)(*packet) == want


@pytest.mark.parametrize("label,port,flags,want", [("unclear TCP Scan", 23, 2, "scan_telnet"), ("Unknown", 2323, 2, "scan_telnet"), ("Unknown", 23, 18, "unknown"), ("unclear TCP Scan", 80, 2, "unclear"),
                                                   ("Benign", 23, 2, "benign"), ("Merlin TCP Flooding", 23, 2, "flood_tcp"), ("Telnet Brute Force", 23, 24, "login")])
def test_a_telnet_scan_needs_a_connection_attempt(label, port, flags, want):
    assert G.classify(label, {"proto": 6, "dport": port, "flags": flags}) == want


def test_units(tmp_path):
    me, victim, srv, c2 = "192.168.20.10", "192.168.18.18", "192.168.4.1", "192.168.34.10"
    p = [(100.0, frame(me, srv, 17))] + [(100.5 + i / 10, frame(srv, me, 17, 80, 1000)) for i in range(3)]
    p += [(104.1 + i / 1000, frame(me, victim, 1)) for i in range(50)] + [(104.2 + i / 1000, frame(victim, me, 1)) for i in range(5)]
    p += [(107.0, frame(me, c2, 6)), (109.5, frame(srv, me, 17, 5, 6))]
    p.sort(key=lambda x: x[0])
    raw = tmp_path / "iotsim-pump-2_0-0_to_OpenvSwitch-1_2-0.pcap"
    capture(raw, p)
    before = raw.read_bytes()
    t = G.units(raw, "merlin", BENIGN, RULES, tmp_path / "store")
    assert raw.read_bytes() == before
    assert list(t.k) == [0, 1, 2, 3, 4] and set(t.device_id) == {"pump-2"} and set(t.kind) == {"pump"}
    assert list(t["sent flood_icmp"]) == [0, 0, 50, 0, 0] and list(t["received flood_icmp"]) == [0, 0, 5, 0, 0]
    assert list(t["sent control"]) == [0, 0, 0, 1, 0]
    assert list(t.fwd_pkts) == [1, 0, 50, 1, 0]          # the last packet starts a flow of the server, not of the device
    assert list(t.active) == [1, 0, 1, 1, 0]
    assert sum(t[c].sum() for c in t if c.startswith(("sent ", "received "))) == len(p)
    assert "ip_a" not in t and np.isfinite(t[G.FEATURES].values.astype(float)).all()


def test_a_device_that_starts_nothing_keeps_its_units(tmp_path):
    raw = tmp_path / "iotsim-pump-2_0-0_to_OpenvSwitch-1_2-0.pcap"
    capture(raw, [(10.0, frame("192.168.4.1", "192.168.20.10", 17)), (13.0, frame("192.168.4.1", "192.168.20.10", 17))])
    t = G.units(raw, "benign", BENIGN, [], tmp_path / "store")
    assert len(t) == 2 and t.active.sum() == 0 and t["received benign"].sum() == 2


def test_time_of_the_authors_tables():
    assert G.microseconds("Jan 14, 2025 18:40:22.618113000 GMT") == 1736880022618113


def test_rules_are_the_pinned_files():
    folder = G.HOME / "rules"
    if not folder.exists():
        pytest.skip("Gotham rules not on this machine")
    benign, rules = G.load_rules("merlin")
    assert len(benign) == 12 and len(rules) == 20
    assert json.loads((folder / "metadata-masscan.json").read_text())[0]["label"] == "TCP Scan"


# ---- the scorer, on made-up units

def made_up(scenario, dev, n=400, floods=()):
    import pandas as pd
    t = pd.DataFrame({**{f: np.zeros(n) for f in G.FEATURES}, **{c: np.zeros(n, int) for c in G.COLUMNS}, "active": 1.0, "k": range(n)})
    t["fwd_pkts"] = t["udp_pkts"] = 2.0 + (np.arange(n) % 3 == 0)
    t["sent benign"] = 2
    for f, a, b in floods:
        t.loc[a:b - 1, f"sent {f}"] = 1000
        t.loc[a:b - 1, "fwd_pkts"] = 1000.0
    return t.assign(kind=dev.rsplit("-", 1)[0], device_id=dev, scenario=scenario, exp_id=f"{scenario}_{dev}", ts=t.k * 2.0)


class Never:
    from sklearn.preprocessing import StandardScaler
    scaler = StandardScaler().fit(np.random.default_rng(0).normal(size=(9, len(G.FEATURES))))

    def predict(self, X):
        return np.tile([1.0, 0.0], (len(X), 1))


def scored(**bend):
    from models.external import score as S
    data = {"window_n": 8}
    nets = {"network": [(Never(), {"data": data, "model": {"family": "tcn"}})], "forest": [(Never(), {"data": data, "model": {"family": "rf"}})]}
    floods = [("flood_icmp", 50, 53), ("flood_udp", 100, 103), ("flood_tcp", 200, 203), ("flood_tcp", 300, 302)]
    c = {}
    for v in (*S.FLOODERS, "pump-1", "pump-2", "lamp-1", "door-1"):
        c[f"benign_{v}"] = made_up("benign", v)
    for v in S.FLOODERS:
        c[f"merlin_{v}"] = made_up("merlin", v, floods=floods)
    for (name, col, a, b), x in bend.get("cells", {}).items():
        c[name].loc[a:b - 1, col] = x
    t = S.table(c, nets, 0.5)
    return S, t, S.rates(t, ("merlin",))


def test_a_clear_flood_is_found_and_the_limits_are_met():
    S, t, r = scored()
    assert r["methods"]["profile"]["recall"] == 1 and r["methods"]["network"]["recall"] == 0
    assert set(r["methods"]["profile"]["fpr"].values()) == {0.0}
    assert r["attack_units"]["building-monitor-1/merlin/flood_tcp"] == 5
    assert r["methods"]["profile"]["floods"]["building-monitor-1/merlin/flood_tcp"] == {"floods": 2, "units_each": [3, 2], "flagged": 2.0, "flagged_within_16s": 2.0}
    assert r["methods"]["profile"]["balanced_accuracy"] == 1 and r["methods"]["network"]["balanced_accuracy"] == 0.5
    assert {k: v["verdict"] for k, v in S.verdict(r).items()} == {k: "supported" for k in ("E-EXT-1", "E-EXT-2", "E-EXT-3")}
    assert r["counted_benign_units"]["pump"] == 2 * (400 - 151)  # the observation time and the unit in which it ends do not count


def test_a_new_benign_habit_fails_only_the_first_limit():
    S, _, r = scored(cells={("benign_lamp-1", "fwd_pkts", 300, 330): 900.0})
    v = S.verdict(r)
    assert r["methods"]["profile"]["fpr"]["lamp"] == pytest.approx(30 / 249)
    assert (v["E-EXT-1"]["verdict"], v["E-EXT-2"]["verdict"], v["E-EXT-3"]["verdict"]) == ("not supported", "supported", "supported")


def test_the_profile_comes_from_the_benign_capture():
    """A flood in the first 300 s of the attack capture must not teach the profile."""
    S, _, r = scored(cells={("merlin_building-monitor-1", "fwd_pkts", 0, 40): 5000.0})
    assert r["methods"]["profile"]["recall"] == 1 and r["methods"]["own_profile"]["recall"] < 1


def test_a_device_that_starts_nothing_has_no_profile_and_no_recall():
    S, t, r = scored(cells={("benign_combined-cycle-1", c, 0, 400): 0.0 for c in ("fwd_pkts", "udp_pkts", "active")})
    assert not t.has_profile[t.device_id == "combined-cycle-1"].any()
    assert r["methods"]["profile"]["recall"] == 0.5 and S.verdict(r)["E-EXT-2"]["verdict"] == "not supported"


def test_the_recomputation_agrees_with_the_scorer():
    from models.external import recompute as C
    S, t, r = scored(cells={("benign_lamp-1", "fwd_pkts", 300, 330): 900.0, ("merlin_building-monitor-1", "fwd_pkts", 200, 202): 1.0, ("benign_building-monitor-1", "bwd_pkts", 380, 390): 50.0})
    for m in ("network", "forest"):
        for s in range(3):
            t[f"{m}_s{s}"] = (t.k + s) % 7 == 0
    r = S.rates(t, ("merlin",))
    text = t.astype(str)
    units = {e: g.to_dict("records") for e, g in text.groupby("exp_id", sort=False)}
    mine, v = C.main(units, {(x["exp_id"], x["k"]): x for g in units.values() for x in g}), S.verdict(r)
    assert mine["E-EXT-1"] == pytest.approx(v["E-EXT-1"]["values"]) and max(mine["E-EXT-1"].values()) > 0
    assert mine["E-EXT-2"] == pytest.approx(v["E-EXT-2"]["value"]) and 0 < mine["E-EXT-2"] < 1
    assert mine["E-EXT-3"] == pytest.approx(v["E-EXT-3"]["values"])
