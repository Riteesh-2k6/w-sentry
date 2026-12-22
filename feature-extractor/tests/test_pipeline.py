"""Self-check for label_join and sequences on a synthetic experiment: the window rule
(before / edge / inside / after the window, attacker ARP), unknown devices, the window
label, and the split leak assertion. Run: python feature-extractor/tests/test_pipeline.py"""
import csv
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import flowmeter  # noqa: E402
import label_join  # noqa: E402
import sequences  # noqa: E402

A, T, S = "10.10.1.66", "10.10.2.10", "10.10.1.11"


def flow(i, ip_a, ip_b, start, end, proto=6, port_b=1883):
    r = {f: 0 for f in flowmeter.FIELDS}
    r.update(flow_id=i, ip_a=ip_a, port_a=40000 + i, ip_b=ip_b, port_b=port_b, start_ts=start, end_ts=end,
             proto=proto, duration=end - start, fwd_pkts=1, expiry_reason="eof")
    return r


def run():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        exp = "exp_test_flood"
        proc = root / "dataset" / "processed" / exp
        proc.mkdir(parents=True)
        rows = [flow(0, S, T, 100.0, 130.0),      # benign sensor session
                flow(1, A, T, 100.0, 109.0),      # attacker->target, ends before window (110): benign by rule
                flow(2, A, T, 105.0, 110.0),      # ends exactly at window start: attack (closed interval)
                flow(3, T, A, 115.0, 116.0),      # reversed direction inside window: attack
                flow(4, A, T, 120.0, 125.0),      # ends exactly at window end: attack
                flow(5, A, T, 120.1, 121.0),      # starts after window end: benign by rule
                flow(6, A, "10.10.1.254", 112.0, 113.0, proto=2054, port_b=0),  # attacker ARP: benign
                flow(7, "10.9.9.9", T, 112.0, 113.0),  # unknown device
                flow(8, A, T, 126.0, 127.0)]  # attacker->target after the window: benign
        with (proc / "flows.csv").open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=flowmeter.FIELDS, lineterminator="\n"); w.writeheader(); w.writerows(rows)
        man = {"exp_id": exp, "scenario_id": "t", "attack_family": "flood_tcp", "label_default": "benign",
               "label_windows": [{"start_offset_s": 10, "end_offset_s": 20, "attacker_ip": A, "target_ip": T, "label": "flood_tcp"}],
               "devices": [{"device_id": "attacker-01", "ip": A}, {"device_id": "broker", "ip": T}, {"device_id": "temp-sensor-01", "ip": S}],
               "processed": f"dataset/processed/{exp}/flows.csv"}
        mp = root / "m.json"; mp.write_text(json.dumps(man))
        res = label_join.join(mp, root=root)  # no attacker log in root -> manifest offsets from capture start 100.0
        assert res["windows"][0]["source"] == "manifest" and res["windows"][0]["start_ts"] == 110.0, res
        got = {r["flow_id"]: (r["device_id"], r["label"], r["attack_family"]) for r in csv.DictReader((proc / "flows_labelled.csv").open())}
        assert got["0"] == ("temp-sensor-01", "benign", "none"), got
        assert got["1"] == ("attacker-01", "benign", "none") and got["5"] == ("attacker-01", "benign", "none"), got
        assert got["2"][1] == got["3"][1] == got["4"][1] == "attack" and got["3"] == ("broker", "attack", "flood_tcp"), got
        assert got["6"] == ("attacker-01", "benign", "none") and got["7"] == ("unknown", "benign", "none"), got
        assert json.loads(mp.read_text())["labels"]["counts"]["label"] == {"attack": 3, "benign": 6}, "manifest counts"
        split = {"name": "t", "schema_version": "0.1.1", "splits": {"train": {"exp_ids": [exp], "device_ids": ["attacker-01"]},
                                                                 "test": {"exp_ids": [exp], "device_ids": ["temp-sensor-01", "broker"]}}}
        built = sequences.build(split, n=2, stride=1, root=root)
        tr = built["splits"]["train"]
        # attacker flows in chronological order: 1, 2, 6, 4, 5, 8 -> five windows of two
        assert len(tr["X"]) == 5 and [m["label"] for m in tr["meta"]] == [1, 1, 1, 1, 0], tr["meta"]
        assert tr["meta"][2]["flow_id_min"] == 4 and tr["meta"][2]["flow_id_max"] == 6, tr["meta"][2]
        assert tr["meta"][0]["family"] == "flood_tcp" and tr["meta"][-1]["family"] == "none", tr["meta"]
        assert all(len(x) == 2 and len(x[0]) == len(built["features"]) for x in tr["X"])
        split["splits"]["test"]["device_ids"].append("attacker-01")  # same device interval in two splits
        try:
            sequences.build(split, n=2, stride=1, root=root); raise SystemExit("leak not caught")
        except AssertionError as e:
            assert "appears in splits" in str(e), e
    print("pipeline self-check passed")


def test_pipeline():
    run()


def test_cidr_target_windows():
    """scan_host windows list CIDRs: attacker to any address in them is attack, other pairs are not."""
    w = {"attacker_ip": "10.10.1.66", "target_ip": "10.10.1.0/24,10.10.2.10/32"}
    assert label_join.pair_matches({"10.10.1.66", "10.10.1.12"}, w)
    assert label_join.pair_matches({"10.10.1.66", "10.10.2.10"}, w)
    assert not label_join.pair_matches({"10.10.1.66", "10.10.2.22"}, w)
    assert not label_join.pair_matches({"10.10.1.11", "10.10.1.12"}, w)
    assert label_join.pair_matches({"10.10.1.66", "10.10.2.10"}, {"attacker_ip": "10.10.1.66", "target_ip": "10.10.2.10"})


def test_attacker_port_range_keeps_the_devices_own_session_benign():
    """A device floods the broker it also publishes to: only flows from the tool's source-port range are attack."""
    w = {"attacker_ip": A, "target_ip": T, "start_ts": 110.0, "end_ts": 120.0, "label": "flood_tcp",
         "attacker_port_range": [1024, 32767], "flows": 0}
    own, tool, back = flow(0, A, T, 100.0, 130.0), flow(1, A, T, 112.0, 112.1), flow(2, T, A, 113.0, 113.1)
    own["port_a"], tool["port_a"], back["port_a"], back["port_b"] = 40000, 2000, 1883, 2000
    assert [label_join.label_flow(r, [w], "benign")[0] for r in (own, tool, back)] == ["benign", "attack", "attack"]
    del w["attacker_port_range"]  # windows without the field keep the pair rule
    assert label_join.label_flow(own, [w], "benign")[0] == "attack"


def test_attacker_port_range_does_not_exempt_icmp_backscatter():
    """ICMP has no ports (port_a = port_b = 0): the target's port-unreachable replies to a UDP flood confined to a
    source-port range are attack traffic, inside the window only."""
    w = {"attacker_ip": A, "target_ip": T, "start_ts": 110.0, "end_ts": 120.0, "label": "flood_udp",
         "attacker_port_range": [1024, 32767], "flows": 0}
    icmp, before = flow(0, T, A, 111.0, 119.0), flow(1, T, A, 100.0, 101.0)
    for r in (icmp, before):
        r["proto"], r["port_a"], r["port_b"] = 1, 0, 0
    assert [label_join.label_flow(r, [w], "benign")[0] for r in (icmp, before)] == ["attack", "benign"]


if __name__ == "__main__":
    run()
    test_attacker_port_range_does_not_exempt_icmp_backscatter()
    test_cidr_target_windows()
    test_attacker_port_range_keeps_the_devices_own_session_benign()
