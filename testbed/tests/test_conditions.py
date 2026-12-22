"""Independent-evaluation scenarios: one factor per condition, and labelling on the new subnets."""
import importlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in ("testbed/orchestration", "testbed/attackers", "feature-extractor/python"):
    sys.path.insert(0, str(ROOT / p))
import label_join  # noqa: E402
from make_independent import independent  # noqa: E402


def test_one_factor_per_condition():
    a, b, c = (independent("attack_scan_host_v3", 19, x)[1] for x in "abc")
    assert [s["compose_override"] for s in (a, b, c)] == [False, True, True]
    assert b["network_config"] == a["network_config"] and b["attacker_identity"] != a["attacker_identity"]
    assert c["network_config"] != a["network_config"] and c["attacker_identity"]["device_id"] == "attacker-01"
    assert "10.10." not in json.dumps([c["env"], c["devices"], c["label_windows"]])
    assert not {"LAN_PREFIX", "ATTACKER_ID"} & set(a["env"])


def test_floods_request_the_achieved_training_rates():
    for name, rate in (("attack_flood_udp_v3", "25"), ("attack_flood_icmp_v3", "22"), ("attack_syn_flood_v3", "21")):
        assert independent(name, 23, "a")[1]["env"]["ATTACK_RATE_PPS"] == rate


def test_labelling_on_new_subnets():
    _, c = independent("attack_scan_host_v3", 19, "c")
    w = {**c["label_windows"][0], "start_ts": 0, "end_ts": 10, "flows": 0}
    row = {"ip_a": "10.20.31.66", "ip_b": "10.20.31.12", "start_ts": 1, "end_ts": 2, "proto": "2054"}
    assert label_join.label_flow(row, [w], "benign") == ("attack", "scan_host")


def test_attacker_peers_follow_the_broker_subnet(monkeypatch=None):
    old = os.environ.get("BROKER_HOST")
    os.environ["BROKER_HOST"] = "10.20.47.20"
    try:
        import attack
        importlib.reload(attack)
        assert (attack.COAP_PEER, attack.MODBUS_PEER) == ("10.20.47.32", "10.20.47.22")
    finally:
        os.environ.pop("BROKER_HOST") if old is None else os.environ.__setitem__("BROKER_HOST", old)
        importlib.reload(attack)
