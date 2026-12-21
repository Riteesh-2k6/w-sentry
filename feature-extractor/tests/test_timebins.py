"""Self-check for timebins.py on a synthetic capture: a long-lived flow counts in every bin it
carries packets in and nowhere else, empty bins stay (masked), the attacker's bins overlapping
the window are attack and the target's are not, packets are conserved, reruns give the same
digest, and an (exp, device) in two splits is refused. Run: python feature-extractor/tests/test_timebins.py"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import flowmeter  # noqa: E402
import label_join  # noqa: E402
import timebins  # noqa: E402
from test_flowmeter import eth, ipv4, pcap, tcp  # noqa: E402

A, T, S = "10.10.1.66", "10.10.2.10", "10.10.1.11"
SYN, ACK, RST, PSH = flowmeter.TCP_SYN, flowmeter.TCP_ACK, flowmeter.TCP_RST, flowmeter.TCP_PSH


def run():
    frames = [(100.0, eth(ipv4(S, T, 6, tcp(40000, 1883, SYN)))),          # sensor session opens (bin 0)
              (100.1, eth(ipv4(T, S, 6, tcp(1883, 40000, SYN | ACK)))),
              (100.2, eth(ipv4(S, T, 6, tcp(40000, 1883, ACK))))]
    frames += [(100.0 + 2 * k, eth(ipv4(S, T, 6, tcp(40000, 1883, PSH | ACK, b"x" * 10)))) for k in (2, 3)]  # bins 4, 6
    frames += [(103.0 + 0.1 * k, eth(ipv4(A, T, 6, tcp(50000 + k, 1883, SYN)))) for k in range(3)]  # attacker, bin 3
    frames += [(103.05 + 0.1 * k, eth(ipv4(T, A, 6, tcp(1883, 50000 + k, RST | ACK)))) for k in range(3)]
    frames.append((109.5, eth(ipv4(S, T, 6, tcp(40000, 1883, PSH | ACK, b"y" * 10)))))  # last packet, bin 9
    frames.sort(key=lambda f: f[0])
    with tempfile.TemporaryDirectory() as d:
        root, exp = Path(d), "exp_test_bins"
        (root / "dataset" / "raw" / exp).mkdir(parents=True)
        (root / "dataset" / "processed" / exp).mkdir(parents=True)
        (root / "dataset" / "manifests").mkdir(parents=True)
        cap = root / "dataset" / "raw" / exp / f"{exp}.pcap"
        cap.write_bytes(pcap(frames))
        flowmeter.extract(cap, root / "dataset" / "processed" / exp / "flows.csv")
        man = {"exp_id": exp, "scenario_id": "t", "label_default": "benign",
               "label_windows": [{"label": "flood_tcp", "attacker_ip": A, "target_ip": T, "start_ts": 102.9, "end_ts": 103.3}],
               "devices": [{"device_id": "attacker-01", "ip": A}, {"device_id": "broker", "ip": T}, {"device_id": "temp-sensor-01", "ip": S}],
               "pcap": {"path": f"dataset/raw/{exp}/{exp}.pcap"}, "processed": f"dataset/processed/{exp}/flows.csv",
               "capture": {"first_packet_ts": 100.0, "last_packet_ts": 109.5}}
        mp = root / "dataset" / "manifests" / f"{exp}.json"
        mp.write_text(json.dumps(man))
        label_join.join(mp, root=root)
        split = {"name": "t", "splits": {"train": {"exp_ids": [exp], "device_ids": None}}}
        res = timebins.build(split, 1.0, root=root)
        rows = res["splits"]["train"]["rows"]
        seq = {dev: [r for r in rows if r["device_id"] == dev] for dev in ("attacker-01", "temp-sensor-01")}
        assert set(r["device_id"] for r in rows) == set(seq), "the broker only responds, so it owns no flow"
        assert all(len(v) == 10 for v in seq.values()), "bins 0..9 for each device, empty ones kept"
        sensor = seq["temp-sensor-01"]
        assert [r["active"] for r in sensor] == [1, 0, 0, 0, 1, 0, 1, 0, 0, 1], sensor
        assert sensor[0]["fwd_pkts"] == 2 and sensor[0]["bwd_pkts"] == 1 and sensor[0]["new_flows"] == 1 and sensor[0]["syn_cnt"] == 2
        assert sensor[4]["flows_seen"] == 1 and sensor[4]["new_flows"] == 0 and sensor[4]["fwd_payload_bytes"] == 10
        assert all(r[f] == 0 for r in sensor if not r["active"] for f in timebins.FEATURES), "empty bins are zeros"
        att = seq["attacker-01"]
        assert [r["label"] for r in att] == [0, 0, 1, 1, 0, 0, 0, 0, 0, 0], "bins 2 and 3 overlap [102.9, 103.3]"
        assert att[3]["new_flows"] == 3 and att[3]["closed_flows"] == 3 and att[3]["rst_cnt"] == 3 and att[3]["attack_pkts"] == 6
        assert att[2]["attack_pkts"] == 0 and att[2]["active"] == 0, "label by window, purity reported via attack_pkts"
        assert all(r["label"] == 0 for r in sensor), "only the attacker's bins can be attack"
        assert timebins.build(split, 1.0, root=root)["splits"]["train"]["digest"] == res["splits"]["train"]["digest"]
        st = timebins.stats(res)["train"]
        assert st["windows"][0]["coverage"] == 1.0 and st["attack_bins_without_attack_pkts"] == 1, st
        split["splits"]["test"] = {"exp_ids": [exp], "device_ids": ["attacker-01"]}
        try:
            timebins.build(split, 1.0, root=root); raise SystemExit("leak not caught")
        except AssertionError as e:
            assert "more than one split" in str(e), e
    print("timebins self-check passed")


def test_timebins():
    run()


if __name__ == "__main__":
    run()
