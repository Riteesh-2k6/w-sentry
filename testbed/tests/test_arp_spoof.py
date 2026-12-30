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
import backfill_windows  # noqa: E402
import report_attack_run  # noqa: E402
import run_experiment  # noqa: E402
from test_arpfacts import EVIL, GW, MAC, PLC, PLUG, arp  # noqa: E402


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
    monkeypatch.setattr(attack, "relays", lambda: True)
    waits = []
    monkeypatch.setattr(attack.time, "sleep", waits.append)
    return sent, events, waits


@pytest.mark.parametrize("victim", ["", PLUG])
def test_forges_for_the_duration_then_repairs(lab, monkeypatch, victim):
    sent, events, waits = lab
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", victim)
    attack.arp_spoof()
    assert {f["psrc"] for f in sent} == {GW} and {f["dst"] for f in sent} == {MAC[PLUG] if victim else "ff:ff:ff:ff:ff:ff"}
    assert [f["hwsrc"] for f in sent] == [MAC[EVIL]] * 5 + [MAC[GW]] * 4
    assert {(f["src"], f["op"], f["pdst"]) for f in sent} == {(MAC[EVIL], 2, victim or GW)}
    assert waits == [1.2] * 4                                                     # slower than Linux's 1 s lock
    assert [e["event"] for e in events] == ["arpspoof_begin", "arpspoof_end", "arp_repair_sent"]
    assert events[0]["own_mac"] == MAC[EVIL] and events[0]["claimed_ip"] == GW and events[1]["frames"] == 5


def test_requests_and_replies_take_turns(lab, monkeypatch):
    monkeypatch.setattr(attack, "ARP_OPS", (2, 1))
    attack.arp_spoof()
    assert [f["op"] for f in lab[0]] == [2, 1, 2, 1, 2] + [2] * 4 and {f["psrc"] for f in lab[0]} == {GW}


def test_two_way_also_deceives_the_gateway_and_repairs_both(lab, monkeypatch):
    sent, events, _ = lab
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", PLUG)
    monkeypatch.setattr(attack, "ARP_TWO_WAY", True)
    attack.arp_spoof()
    pair = lambda mac: [(MAC[PLUG], GW, mac or MAC[GW]), (MAC[GW], PLUG, mac or MAC[PLUG])]
    assert [(f["dst"], f["psrc"], f["hwsrc"]) for f in sent] == pair(MAC[EVIL]) * 5 + pair(None) * 4
    assert (events[1]["frames"], events[1]["visible"]) == (10, 5)                  # the gateway sees its own half
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", "")
    with pytest.raises(SystemExit, match="victim"):
        attack.arp_spoof()


def test_two_way_repair_survives_a_failed_re_resolution(lab, monkeypatch):
    # Regression: the two-way repair must heal the gateway with the victim's real MAC even when the
    # victim can no longer be resolved after the attack. The old code re-resolved at repair time;
    # getmacbyip() -> None then made scapy backfill the attacker's own MAC and re-poison the gateway.
    sent, _, _ = lab
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", PLUG)
    monkeypatch.setattr(attack, "ARP_TWO_WAY", True)
    seen = {"n": 0}

    def flaky(addr):
        if addr == PLUG:
            seen["n"] += 1
            return MAC[PLUG] if seen["n"] == 1 else None                          # resolves once, then fails
        return MAC.get(addr)

    monkeypatch.setattr(sys.modules["scapy.all"], "getmacbyip", flaky)
    attack.arp_spoof()
    pair = lambda mac: [(MAC[PLUG], GW, mac or MAC[GW]), (MAC[GW], PLUG, mac or MAC[PLUG])]
    assert [(f["dst"], f["psrc"], f["hwsrc"]) for f in sent] == pair(MAC[EVIL]) * 5 + pair(None) * 4


@pytest.mark.parametrize("how,claimed", [("sender", EVIL), ("framed", PLC)])
def test_disguise_uses_another_devices_mac_but_repairs_under_its_own(lab, monkeypatch, how, claimed):
    sent, events, _ = lab
    monkeypatch.setattr(attack, "ARP_DISGUISE", how)
    monkeypatch.setattr(attack, "ARP_DISGUISE_IP", PLC)
    attack.arp_spoof()
    assert [(f["src"], f["hwsrc"]) for f in sent] == [(MAC[PLC], MAC[claimed])] * 5 + [(MAC[EVIL], MAC[GW])] * 4
    assert (events[0]["own_mac"], events[0]["forged_mac"], events[0]["sender_mac"]) == (MAC[EVIL], MAC[claimed], MAC[PLC])
    for bad in ("", EVIL, GW, "10.10.1.98", "10.10.2.10"):                         # nobody, itself, the claimed one, no answer, elsewhere
        monkeypatch.setattr(attack, "ARP_DISGUISE_IP", bad)
        sent.clear()
        try:
            attack.arp_spoof()
        except SystemExit:
            pass
        assert not sent


def test_repairs_when_it_breaks_off_and_sends_nothing_if_it_could_not_repair(lab, monkeypatch):
    sent, events, _ = lab

    def broken(interval, duration, send_one):
        send_one(0)
        raise RuntimeError
    with monkeypatch.context() as m:
        m.setattr(attack, "paced_loop", broken)
        with pytest.raises(RuntimeError):
            attack.arp_spoof()
    assert [f["hwsrc"] for f in sent] == [MAC[EVIL]] + [MAC[GW]] * 4
    del sent[:], events[:]
    monkeypatch.setattr(attack, "ARP_CLAIM_IP", "10.10.1.99")
    attack.arp_spoof()
    assert not sent and [e["event"] for e in events] == ["error"]
    monkeypatch.setattr(attack, "ARP_CLAIM_IP", GW)
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", "10.10.1.98")                    # the victim does not answer
    attack.arp_spoof()
    assert not sent


@pytest.mark.parametrize("claim,victim", [("10.10.2.10", ""), (EVIL, ""), (GW, EVIL), (GW, GW), (GW, "10.10.2.10")])
def test_only_other_devices_of_the_own_subnet(lab, monkeypatch, claim, victim):
    monkeypatch.setattr(attack, "ARP_CLAIM_IP", claim)
    monkeypatch.setattr(attack, "ARP_VICTIM_IP", victim)
    with pytest.raises(SystemExit, match="own subnet"):
        attack.arp_spoof()
    assert not lab[0] and not lab[1]


def test_report_holds_the_log_against_the_capture():
    ip = lambda src, mac: b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) + b"\x08\x00" + b"\0" * 12 + bytes(map(int, src.split("."))) + b"\0" * 4
    man = {"macs": MAC, "devices": [{"ip": i} for i in MAC]}
    evs = [{"event": "arpspoof_begin", "ts": 10.0, "own_mac": MAC[EVIL], "claimed_ip": GW, "victim_ip": "broadcast"},
           {"event": "arpspoof_end", "ts": 20.0, "frames": 1}, {"event": "arp_repair_sent", "ts": 25.0}]
    at = lambda t, f: (t, 1, f, len(f))
    good = [at(11.0, arp(GW, MAC[EVIL])), at(15.0, ip(PLUG, MAC[EVIL])), at(16.0, ip(PLC, MAC[EVIL])), at(30.0, ip(PLUG, MAC[PLUG])), at(30.0, ip(EVIL, MAC[EVIL])), at(30.0, ip(PLC, MAC[PLC]))]
    verdict = lambda p=good, e=evs, m=man: all(report_attack_run.arp_checks(p, e, m)[1].values())
    alone = [{**evs[0], "victim_ip": PLUG}, *evs[1:]]
    only_plug = [good[1], *good[3:]]
    assert verdict() and verdict(only_plug, alone)
    assert not verdict(good[:2] + good[3:]) and not verdict(only_plug[1:], alone) and not verdict(good[1:], alone)  # every victim fell for it, nobody else
    assert verdict([*good, good[1], at(12.0, ip(PLUG, MAC[PLUG]))]) and not verdict([*good, at(12.0, ip(PLUG, MAC[PLUG]))])   # for most of its packets
    assert not verdict(good[:-1])                                                   # a victim that stays silent is not repaired
    assert not verdict(good[1:]) and not verdict(good, alone) and not verdict(good + [at(31.0, ip(PLUG, MAC[EVIL]))])
    assert not verdict(e=evs[:2]) and not verdict(e=[{"event": "error", "ts": 1.0}]) and not verdict(m={**man, "macs": {GW: MAC[GW]}})


def test_report_knows_the_harder_variants():
    raw = lambda m: bytes.fromhex(m.replace(":", ""))
    ip = lambda src, mac, dst="10.10.2.10", to=MAC[GW]: raw(to) + raw(mac) + b"\x08\x00" + b"\0" * 12 + bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
    at = lambda t, f: (t, 1, f, len(f))
    man = {"macs": MAC, "devices": [{"ip": i} for i in MAC]}
    quiet = [at(t / 2, ip(i, MAC[i])) for i in (PLUG, PLC, EVIL) for t in range(20)] + [at(30.0, ip(i, MAC[i])) for i in (PLUG, PLC, EVIL)]
    base = [*quiet, *(at(10.5 + t, ip(EVIL, MAC[EVIL])) for t in range(9)), *(at(10.5 + t, ip(PLC, MAC[PLC])) for t in range(9))]      # only the plug is attacked
    begin = {"event": "arpspoof_begin", "ts": 10.0, "own_mac": MAC[EVIL], "forged_mac": MAC[EVIL], "sender_mac": MAC[EVIL], "claimed_ip": GW, "victim_ip": PLUG, "two_way": False, "relay": True}
    failed = lambda p, frames=5, visible=0, **kw: {k for k, ok in report_attack_run.arp_checks(
        p, [{**begin, **kw}, {"event": "arpspoof_end", "ts": 20.0, "frames": frames, "visible": visible}, {"event": "arp_repair_sent", "ts": 25.0}], man)[1].items() if not ok}
    relayed, cut = at(15.0, ip(PLUG, MAC[EVIL])), {"relay": False}
    effect = {"attack_took_effect_on_its_victims_only"}
    assert failed([*base, relayed]) == set() == failed(base, **cut)
    assert failed(base) == effect == failed([*base, relayed], **cut)               # says it relays but does not, and the other way round
    assert failed([*base, *(at(10.5 + t / 2, ip(PLUG, MAC[PLUG])) for t in range(19))], **cut) == effect     # the victim just went on
    assert failed(base, frames=0, **cut) == effect                                 # a cut that sent no forged frames did not take effect
    back = [at(16.0, ip("10.10.2.10", MAC[GW], PLUG, MAC[EVIL])), at(12.0, arp(PLUG, MAC[EVIL]))]
    assert failed([*base, relayed, *back], 10, 1, two_way=True) == set()
    assert failed([*base, relayed, back[1]], 10, 1, two_way=True) == effect        # the gateway did not fall for it
    everyone = [*quiet, *(at(10.5 + t, ip(EVIL, MAC[EVIL])) for t in range(9)), at(11.0, arp(GW, MAC[PLC], eth=MAC[PLC]))]
    assert failed(everyone, 1, 1, victim_ip="broadcast", forged_mac=MAC[PLC], sender_mac=MAC[PLC]) == set()
    assert failed([*everyone, at(16.0, ip(PLUG, MAC[PLC]))], 1, 1, victim_ip="broadcast", forged_mac=MAC[PLC], sender_mac=MAC[PLC]) == set()  # the framed device passes it on
    assert failed([p for p in base if not (10 < p[0] < 20 and p[2][6:12] == raw(MAC[EVIL]))] + [relayed]) == {"attacking_host_keeps_working"}


@pytest.mark.parametrize("name", ["ARP_CLAIM_IP", "ARP_VICTIM_IP", "ARP_DISGUISE_IP"])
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


def test_forged_arp_matches_framed_and_two_way():
    # framed: the forged claim carries another device's MAC, so the old (claimed_ip, own_mac) match missed it
    fb = {"ts": 10.0, "own_mac": MAC[EVIL], "forged_mac": MAC[PLC], "claimed_ip": GW, "victim_ip": PLUG}
    assert label_join.forged_arp([(11.0, 1, arp(GW, MAC[PLC]), 0)], fb, {"ts": 20.0}) == [11.0]
    # two-way: the gateway-facing forgery names the victim's IP, not the gateway's
    tb = {"ts": 10.0, "own_mac": MAC[EVIL], "claimed_ip": GW, "victim_ip": PLUG, "two_way": True}
    assert label_join.forged_arp([(12.0, 1, arp(PLUG, MAC[EVIL]), 0)], tb, {"ts": 20.0}) == [12.0]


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


@pytest.mark.parametrize("docker", ["ok", "fails", "one missing"])
def test_the_recording_keeps_the_list_or_says_what_is_missing(monkeypatch, tmp_path, capsys, docker):
    """main() from scenario to manifest, without Docker."""
    from test_arpfacts import struct
    R, w = run_experiment, {"label": "arp_spoof", "attacker_ip": EVIL, "target_ip": "10.10.1.0/24", "claimed_ip": GW, "start_offset_s": 0, "end_offset_s": 9}
    devices = [{"device_id": "gateway", "role": "gateway", "ip": GW}, {"device_id": "attacker-01", "role": "attacker", "ip": EVIL}]
    (tmp_path / "testbed/scenarios").mkdir(parents=True)
    (tmp_path / "dataset/manifests").mkdir(parents=True)
    (tmp_path / "c.yml").write_text("")
    (tmp_path / "testbed/scenarios/x.json").write_text(json.dumps({"scenario_id": "x", "description": "", "attack_family": "arp_spoof", "label_default": "benign",
                                                                   "capture_location": "", "devices": devices, "env": {}, "label_windows": [w]}))
    f = arp(GW, MAC[EVIL])
    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 7, 0, len(f), len(f)) + f

    def compose(*a, **k):
        if a[0] == "cp":
            Path(a[2]).write_bytes(pcap)
        return types.SimpleNamespace(stdout="", stderr="")

    def macs(env):
        if docker == "fails":
            raise run_experiment.subprocess.CalledProcessError(1, "docker")
        return {k: MAC[k] for k in ((GW, EVIL) if docker == "ok" else (GW,))}
    for k, v in dict(ROOT=tmp_path, COMPOSE=tmp_path / "c.yml", FILES=[tmp_path / "c.yml"], compose=compose, container_macs=macs,
                     service_states=lambda env: {}, git_commit=lambda: {}).items():
        monkeypatch.setattr(R, k, v)
    monkeypatch.setattr(sys, "argv", ["run_experiment.py", "--scenario", "x", "--duration", "0"])
    R.main()
    m = json.loads(next((tmp_path / "dataset/manifests").glob("*.json")).read_text())
    assert m["devices"] == devices and m["label_windows"][0]["claimed_ip"] == GW   # later checks compare the devices with the scenario
    assert m["macs"] == {"ok": {GW: MAC[GW], EVIL: MAC[EVIL]}, "fails": {}, "one missing": {GW: MAC[GW]}}[docker]
    assert ("attacker-01" in capsys.readouterr().out) == (docker != "ok")


def test_backfill_keeps_what_decides_the_labels(monkeypatch, tmp_path):
    monkeypatch.setattr(backfill_windows, "ROOT", tmp_path)
    monkeypatch.setattr(backfill_windows, "capture_span", lambda p: (0.0, 9.0, 1))
    w = {"label": "arp_spoof", "attacker_ip": EVIL, "target_ip": GW, "claimed_ip": GW, "attacker_port_range": [1, 2], "declared_offset_s": [0, 9]}
    (tmp_path / "m.json").write_text(json.dumps({"exp_id": "x", "devices": [], "label_windows": [w]}))
    kept = backfill_windows.backfill(tmp_path / "m.json", tmp_path)[2][0]
    assert kept["claimed_ip"] == GW and kept["attacker_port_range"] == [1, 2]


def test_scenarios_and_compose_agree():
    compose = (ROOT / "testbed/network/docker-compose.yml").read_text(encoding="utf-8")
    for name, victim in (("attack_arp_spoof", ""), ("attack_arp_spoof_victim", PLUG)):
        sc = json.loads((ROOT / f"testbed/scenarios/{name}.json").read_text(encoding="utf-8"))
        env, w = sc["env"], sc["label_windows"][0]
        assert env["ATTACK_FAMILY"] == w["label"] == "arp_spoof" and env.get("ATTACK_ARP_VICTIM_IP", "") == victim
        assert w["claimed_ip"] == env["ATTACK_ARP_CLAIM_IP"] == GW and float(env["ATTACK_RATE_PPS"]) <= 2
        for k in ("ATTACK_ARP_CLAIM_IP", "ATTACK_ARP_VICTIM_IP"):
            assert re.search(rf"^\s+{k[7:]}: \$\{{{k}:-", compose, re.M)


def test_variant_scenarios_and_compose_agree():
    base, over = ((ROOT / f"testbed/network/docker-compose{x}.yml").read_text(encoding="utf-8") for x in ("", ".cov2"))
    names = {p.stem for p in (ROOT / "testbed/scenarios").glob("cov2_*.json")}
    assert names == {f"cov2_{v}" for v in ("broadcast", "victim", "victim_cut", "two_way", "disguised", "framed")}
    for name in names:
        sc = json.loads((ROOT / f"testbed/scenarios/{name}.json").read_text(encoding="utf-8"))
        env, w = sc["env"], sc["label_windows"][0]
        assert sc["compose_override"] == "cov2" and sc["smoke"] and env["PLUG_ATTACK_FAMILY"] == w["label"] == "arp_spoof"
        assert w["attacker_ip"] == PLUG and w["claimed_ip"] == GW and w["target_ip"] == env.get("ATTACK_ARP_VICTIM_IP", "10.10.1.0/24")
        assert (w["start_offset_s"], w["end_offset_s"]) == (int(env["PLUG_ATTACK_START_OFFSET_S"]), int(env["PLUG_ATTACK_START_OFFSET_S"]) + int(env["PLUG_ATTACK_DURATION_S"]))
        for k in env:
            assert f"${{{k}:-" in base + over, k                                     # a name nobody reads would change nothing
