"""ARP facts: who claims an address that is not theirs, judged against a given list of MAC addresses."""
import json
import socket
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "feature-extractor/python"), str(ROOT / "gateway")]
import arpfacts as A  # noqa: E402
from policy.engine import PolicyEngine  # noqa: E402

GW, PLUG, PLC, EVIL = "10.10.1.254", "10.10.1.12", "10.10.1.21", "10.10.1.66"
MAC = {GW: "02:00:00:00:00:fe", PLUG: "02:00:00:00:00:12", PLC: "02:00:00:00:00:21", EVIL: "02:00:00:00:00:66"}
DEV = {GW: "gateway", PLUG: "smart-plug-01", PLC: "plc-01", EVIL: "attacker-01"}
OTHER = "02:00:00:00:00:99"


def arp(spa, sha, tpa=PLC, op=2, eth=None, tag=b"", pad=b"\0" * 18):
    raw = lambda m: bytes.fromhex(m.replace(":", ""))
    return (b"\xff" * 6 + raw(eth or sha) + tag + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)
            + raw(sha) + socket.inet_aton(spa) + b"\0" * 6 + socket.inet_aton(tpa) + pad)


def facts(*frames, macs=MAC):
    return list(A.facts(((100.0 + i, 1, f, len(f)) for i, f in enumerate(frames)), DEV, macs, GW))


def who(*frames, **kw):
    return [(r["device_id"], r["protocol"]["arp_spoof"]["claimed_ip"]) for r in facts(*frames, **kw)]


@pytest.mark.parametrize("op", [1, 2])
@pytest.mark.parametrize("claimed", [GW, PLUG])
def test_a_false_claim_names_the_sender_not_the_forged_device(op, claimed):
    assert who(arp(claimed, MAC[EVIL], op=op)) == [("attacker-01", claimed)]


def test_ordinary_arp_is_silent():
    sweep = [arp(PLUG, MAC[PLUG], tpa=f"10.10.1.{i}", op=1) for i in range(1, 254)]
    restart = [arp("0.0.0.0", MAC[PLUG], tpa=PLUG, op=1), arp(PLUG, MAC[PLUG], tpa=PLUG, op=1), arp(PLUG, MAC[PLUG], tpa=PLUG)]
    stranger = [arp("10.10.1.1", OTHER), arp("10.10.1.77", MAC[EVIL])]            # nobody's address
    repaired = [arp(GW, MAC[GW], eth=MAC[EVIL])]                                  # a true statement harms nobody
    assert who(*sweep, *restart, *stranger, *repaired, *(arp(ip, m) for ip, m in MAC.items())) == []


@pytest.mark.parametrize("frame", [
    arp(GW, OTHER),                          # a MAC that nobody has, or a device whose network card was replaced
    arp(GW, OTHER, eth=MAC[EVIL]),           # sender and claimed MAC differ: one of them is made up
    arp(GW, MAC[EVIL], eth=MAC[PLUG]),
    arp(PLUG, MAC[GW]),                      # the gateway never claims a device's address, so its MAC is forged
])
def test_unclear_sender_is_reported_without_a_name(frame):
    assert [d for d, _ in who(frame)] == ["unknown"]


def test_an_address_without_a_known_mac_cannot_be_judged():
    assert who(arp(PLUG, MAC[EVIL]), macs={GW: MAC[GW], EVIL: MAC[EVIL]}) == []
    with pytest.raises(ValueError, match="gateway"):
        facts(macs={PLUG: MAC[PLUG]})        # without the most important address the reader would be blind and silent
    with pytest.raises(ValueError, match="share"):
        facts(macs={**MAC, PLUG: MAC[EVIL]})


def test_mac_case_vlan_tag_and_cut_or_foreign_frames():
    assert who(arp(GW, MAC[EVIL]), macs={k: v.upper() for k, v in MAC.items()}) == [("attacker-01", GW)]
    assert who(arp(GW, MAC[EVIL], tag=b"\x81\x00\x00\x05")) == [("attacker-01", GW)]
    assert who(arp(GW, MAC[EVIL], tag=b"\x88\xa8\x00\x05\x81\x00\x00\x05")) == [("attacker-01", GW)]
    f = arp(GW, MAC[EVIL], pad=b"")
    for i in range(len(f)):
        assert who(f[:i]) == []
    assert who(f[:14] + b"\x00\x06" + f[16:]) == []                               # not Ethernet hardware
    with pytest.raises(ValueError, match="Ethernet"):
        list(A.facts([(1.0, 113, f, len(f))], DEV, MAC, GW))


def test_time_never_runs_backwards():
    f = arp(GW, MAC[EVIL])
    assert [r["ts"] for r in A.facts([(5.0, 1, f, 60), (4.0, 1, f, 60)], DEV, MAC, GW)] == [5.0, 5.0]


def test_a_recording_with_an_incomplete_list_is_refused(tmp_path):
    (tmp_path / "dataset/manifests").mkdir(parents=True)
    f = arp(GW, MAC[EVIL])
    (tmp_path / "x.pcap").write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 7, 0, len(f), len(f)) + f)
    m = {"devices": [{"ip": ip, "device_id": d, "role": d} for ip, d in DEV.items()], "pcap": {"path": "x.pcap"}}
    for macs, ok in ((MAC, True), ({**MAC, "10.10.2.254": OTHER}, True), ({k: v for k, v in MAC.items() if k != PLUG}, False), ({}, False)):
        (tmp_path / "dataset/manifests/x.json").write_text(json.dumps({**m, "macs": macs}))
        if ok:
            assert [r["device_id"] for r in A.exp_facts("x", tmp_path)] == ["attacker-01"]
        else:
            with pytest.raises(ValueError, match="no MAC address"):
                A.exp_facts("x", tmp_path)


def test_through_the_policy_engine():
    e = PolicyEngine(allowlist=["gateway"], gateway_ip=GW, inventory={d: ip for ip, d in DEV.items()})
    ds = [e.handle(r) for r in facts(arp(PLUG, MAC[GW]), arp(GW, OTHER), arp(GW, MAC[EVIL]), arp(GW, MAC[EVIL]))]
    assert [(d["action"], d["rule"], d["src_ip"]) for d in ds] == [
        ("log_only", "R-ARP-SPOOF", None), ("log_only", "R-UNKNOWN-DEVICE", None)] + [("isolate_device", "R-ARP-SPOOF", EVIL)] * 2
    assert [d["enforce"] for d in ds] == [False, False, True, False]              # not extended while it runs
    assert set(e.restricted()) == {"attacker-01"}


def test_a_framed_arp_isolates_the_innocent_device_it_names():
    # Known, disclosed limitation (ADR-015): a frame that carries an innocent device's MAC and claims
    # the gateway's address makes the fact name that device, so R-ARP-SPOOF isolates the innocent one.
    # Only the ingress port or radio could tell the attacker apart, and that check does not exist.
    e = PolicyEngine(allowlist=["gateway"], gateway_ip=GW, inventory={d: i for i, d in DEV.items()})
    [d] = [e.handle(r) for r in facts(arp(GW, MAC[PLC]))]
    assert (d["action"], d["rule"], d["src_ip"], d["enforce"]) == ("isolate_device", "R-ARP-SPOOF", PLC, True)
    assert set(e.restricted()) == {"plc-01"}                                      # the framed device, not the attacker


def ip(src, mac, tag=b"", ihl=0x45):
    raw = lambda m: bytes.fromhex(m.replace(":", ""))
    return b"\x02" * 6 + raw(mac) + tag + b"\x08\x00" + bytes([ihl]) + b"\0" * 11 + socket.inet_aton(src) + socket.inet_aton("10.10.2.10")


def redirected(*frames, macs=MAC, step=1.0):
    return [(r["device_id"], *r["protocol"]["ip_mac_mismatch"].values()) for r in
            A.ip_facts([(100.0 + step * i, 1, f, len(f)) for i, f in enumerate(frames)], DEV, macs, GW)]


def test_a_packet_from_another_devices_mac_names_the_one_that_sent_it():
    assert redirected(ip(PLUG, MAC[EVIL])) == [("attacker-01", PLUG, MAC[EVIL])]
    assert redirected(ip(PLUG, MAC[EVIL], tag=b"\x81\x00\x00\x05")) == [("attacker-01", PLUG, MAC[EVIL])]
    assert redirected(ip(PLUG, OTHER)) == [("unknown", PLUG, OTHER)]               # nobody's MAC, or a replaced network card


def test_ordinary_packets_are_silent():
    own = [ip(i, m) for i, m in MAC.items()]
    forwarded = [ip("10.10.2.10", MAC[GW]), ip("8.8.8.8", MAC[GW]), ip(PLUG, MAC[GW])]      # the gateway passes on others' packets
    unlisted = [ip("0.0.0.0", MAC[PLUG]), ip("10.10.1.77", MAC[EVIL])]                      # DHCP, and an address nobody owns
    f = ip(PLUG, MAC[EVIL])
    assert redirected(*own, *forwarded, *unlisted, arp(PLUG, MAC[EVIL]), *(f[:i] for i in range(len(f) - 4))) == []


def test_one_fact_per_ten_seconds_not_one_per_packet():
    f, g = ip(PLUG, MAC[EVIL]), ip(PLC, MAC[EVIL])
    assert len(redirected(*[f] * 100, step=0.05)) == 1
    assert len(redirected(*[f] * 21)) == 3                                          # at 0, 10 and 20 s
    assert [a for _, a, _ in redirected(f, g, f, g)] == [PLUG, PLC]                 # each address has its own


def test_a_redirected_packet_raises_an_alert_and_restricts_nobody():
    e = PolicyEngine(allowlist=["gateway"], gateway_ip=GW, inventory={d: i for i, d in DEV.items()})
    pk = [(100.0 + 11 * i, 1, f, len(f)) for i, f in enumerate([ip(PLUG, MAC[EVIL]), ip(GW, MAC[EVIL]), ip(PLUG, OTHER)])]
    ds = [e.handle(r) for r in A.ip_facts(pk, DEV, MAC, GW)]
    assert [(d["action"], d["rule"], d["severity"], d["src_ip"]) for d in ds] == [("log_only", "R-IP-MAC", "medium", EVIL)] * 2 + [("log_only", "R-IP-MAC", "medium", None)]
    assert not e.restricted()
    bad = e.handle({"ts": 200.0, "device_id": "plc-01", "protocol": {"ip_mac_mismatch": {"claimed_ip": PLUG, "src_mac": "x"}}})
    assert bad["rule"] != "R-IP-MAC"


def test_a_recording_gives_both_kinds_in_time_order(tmp_path):
    (tmp_path / "dataset/manifests").mkdir(parents=True)
    fr = [ip(PLUG, MAC[EVIL]), arp(GW, MAC[EVIL]), ip(PLC, MAC[EVIL])]
    (tmp_path / "x.pcap").write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", 7 + i, 0, len(f), len(f)) + f for i, f in enumerate(fr)))
    (tmp_path / "dataset/manifests/x.json").write_text(json.dumps({"macs": MAC, "pcap": {"path": "x.pcap"}, "devices": [{"ip": i, "device_id": d, "role": d} for i, d in DEV.items()]}))
    assert [next(iter(r["protocol"])) for r in A.exp_facts("x", tmp_path)] == ["ip_mac_mismatch", "arp_spoof", "ip_mac_mismatch"]
