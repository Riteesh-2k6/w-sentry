"""arp_spoof: what the attack sends, that it repairs the tables, its ground truth, and the recorder's list of MAC addresses.
Nothing is sent: scapy is replaced by a recorder."""
import json
import re
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / p) for p in ("testbed/attackers", "testbed/orchestration", "feature-extractor/python", "feature-extractor/tests")]
import attack  # noqa: E402
import label_join  # noqa: E402
import run_experiment  # noqa: E402
from test_arpfacts import EVIL, GW, MAC, PLUG, arp  # noqa: E402


@pytest.fixture
def lab(monkeypatch):
    """(frames sent, log events); the clock moves only when the attack waits."""
    sent, events, now = [], [], [0.0]

    class Layer:
        def __init__(self, **kw):
            self.f = kw

        def __truediv__(self, other):
            return Layer(**self.f, **other.f)

    scapy = types.SimpleNamespace(ARP=Layer, Ether=Layer, get_if_hwaddr=lambda i: MAC[EVIL], getmacbyip=lambda ip: MAC.get(ip),
                                  conf=types.SimpleNamespace(iface="eth0"), sendp=lambda p, verbose: sent.append(p.f))
    monkeypatch.setitem(sys.modules, "scapy", types.SimpleNamespace(all=scapy))
    monkeypatch.setitem(sys.modules, "scapy.all", scapy)
    monkeypatch.setattr(attack, "log", lambda e, **kw: events.append({"event": e, **kw}))
    loop = attack.paced_loop
    monkeypatch.setattr(attack, "paced_loop", lambda i, d, f: loop(i, d, f, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s)))
    monkeypatch.setattr(attack, "RATE_PPS", 1.0)
    monkeypatch.setattr(attack, "DURATION_S", 5.0)
    monkeypatch.setattr(attack, "ARP_CLAIM_IP", GW)
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", "")
    return sent, events


@pytest.mark.parametrize("victim", ["", PLUG])
def test_forges_for_the_duration_then_repairs(lab, monkeypatch, victim):
    sent, events = lab
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", victim)
    attack.arp_spoof()
    assert {f["psrc"] for f in sent} == {GW} and {f["dst"] for f in sent} == {MAC[PLUG] if victim else "ff:ff:ff:ff:ff:ff"}
    assert [f["hwsrc"] for f in sent] == [MAC[EVIL]] * 5 + [MAC[GW]] * 3
    assert [e["event"] for e in events] == ["arpspoof_begin", "arpspoof_end", "arp_restored"]
    assert events[0]["own_mac"] == MAC[EVIL] and events[0]["claimed_ip"] == GW and events[1]["frames"] == 5


def test_repairs_when_it_breaks_off_and_sends_nothing_if_it_could_not_repair(lab, monkeypatch):
    sent, events = lab

    def broken(interval, duration, send_one):
        send_one(0)
        raise RuntimeError
    with monkeypatch.context() as m:
        m.setattr(attack, "paced_loop", broken)
        with pytest.raises(RuntimeError):
            attack.arp_spoof()
    assert [f["hwsrc"] for f in sent] == [MAC[EVIL]] + [MAC[GW]] * 3
    del sent[:], events[:]
    monkeypatch.setattr(attack, "ARP_CLAIM_IP", "10.10.1.99")
    attack.arp_spoof()
    assert not sent and [e["event"] for e in events] == ["error"]


@pytest.mark.parametrize("name", ["ARP_CLAIM_IP", "ARP_VICTIM_IP"])
def test_only_inside_the_lab(monkeypatch, name):
    monkeypatch.setattr(attack, name, "192.168.1.1")
    monkeypatch.setattr(attack, "log", lambda *a, **k: pytest.fail("acted before the check"))
    with pytest.raises(SystemExit, match="outside the lab"):
        attack.main()


def test_ground_truth_is_the_attackers_own_frames_by_mac():
    begin = {"ts": 10.0, "own_mac": MAC[EVIL], "claimed_ip": GW}
    frames = [arp(GW, MAC[EVIL]), arp(GW, MAC[GW]), arp(GW, MAC[GW], eth=MAC[EVIL]), arp(EVIL, MAC[EVIL])]
    packets = [(t, 1, f, len(f)) for t in (9.0, 11.0, 21.0) for f in frames]
    assert label_join.forged_arp(packets, begin, {"ts": 20.0}) == [11.0]


def test_no_flow_is_labelled_by_the_forged_address():
    w = {"label": "arp_spoof", "attacker_ip": EVIL, "target_ip": "10.10.1.0/24", "claimed_ip": GW, "start_offset_s": 0, "end_offset_s": 9}
    out = label_join.resolve_windows({"exp_id": "x", "devices": [], "label_windows": [w]}, 0.0, "manifest")
    row = {"ip_a": EVIL, "ip_b": GW, "start_ts": "1", "end_ts": "2", "proto": "0"}
    assert label_join.label_flow(row, out, "benign") == ("benign", "none")
    sc = {"devices": [], "label_windows": [w]}
    kept = run_experiment.resolve_label_windows(sc, "nowhere", 0.0)[0]
    assert kept["claimed_ip"] == GW
    assert label_join.resolve_windows({"exp_id": "x", "devices": [], "label_windows": [kept]}, 0.0)[0]["claimed_ip"] == GW


def test_recorder_lists_macs_from_docker(monkeypatch):
    nets = [{"NetworkSettings": {"Networks": {"iot_lan": {"IPAddress": GW, "MacAddress": MAC[GW]}, "up": {"IPAddress": "10.10.2.254", "MacAddress": "02:00:00:00:00:fd"}}}},
            {"NetworkSettings": {"Networks": {"iot_lan": {"IPAddress": "", "MacAddress": ""}}}}]
    monkeypatch.setattr(run_experiment, "compose", lambda *a, **k: types.SimpleNamespace(stdout="abc\ndef\n"))
    monkeypatch.setattr(run_experiment, "sh", lambda *a, **k: types.SimpleNamespace(stdout=json.dumps(nets)) if a[2:] == ("abc", "def") else pytest.fail(str(a)))
    assert run_experiment.container_macs({}) == {GW: MAC[GW], "10.10.2.254": "02:00:00:00:00:fd"}


def test_scenarios_and_compose_agree():
    compose = (ROOT / "testbed/network/docker-compose.yml").read_text(encoding="utf-8")
    for name, victim in (("attack_arp_spoof", ""), ("attack_arp_spoof_victim", PLUG)):
        sc = json.loads((ROOT / f"testbed/scenarios/{name}.json").read_text(encoding="utf-8"))
        env, w = sc["env"], sc["label_windows"][0]
        assert env["ATTACK_FAMILY"] == w["label"] == "arp_spoof" and env.get("ATTACK_ARP_VICTIM_IP", "") == victim
        assert w["claimed_ip"] == env["ATTACK_ARP_CLAIM_IP"] == GW and float(env["ATTACK_RATE_PPS"]) <= 2
        for k in ("ATTACK_ARP_CLAIM_IP", "ATTACK_ARP_VICTIM_IP"):
            assert re.search(rf"^\s+{k[7:]}: \$\{{{k}:-", compose, re.M)
