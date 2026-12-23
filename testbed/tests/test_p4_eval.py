"""Phase 4 evaluation scenarios: the table of experiments/configs/p4_protocol.md, section 1. Generated, never recorded here."""
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in ("testbed/orchestration", "testbed/attackers"):
    sys.path.insert(0, str(ROOT / p))
import attack  # noqa: E402
from make_p4_eval import scenarios, smoke  # noqa: E402

UNSEEN = {"smart-plug-02", "camera-01", "thermostat-01"}
ids = lambda s: {d["device_id"] for d in s["devices"]}
duration = lambda s: int(re.search(r"--duration (\d+)", s["description"]).group(1))


def test_each_set_is_the_table():
    scs = dict(scenarios())
    for seed in (29, 31):
        mine = [s for n, s in scs.items() if s["capture_set"] == f"P4-{seed}"]
        kinds = Counter(s["p4_row"] for s in mine)
        assert kinds == {"known_attacker": 21, "same_device": 9, "benign": 1, "unseen_after": 3, "unseen_inside": 3}
        assert set(Counter(s["attack_family"] for s in mine if s["p4_row"] == "known_attacker").values()) == {3}
        for s in mine:
            assert bool(ids(s) & UNSEEN) == (s["p4_row"] in ("benign", "unseen_after", "unseen_inside"))
            if ids(s) & UNSEEN:
                assert UNSEEN | {"media-sink-01"} <= ids(s) and s["compose_override"] == "p4"
    assert len(scs) == 2 * 37 and len({json.dumps(s["env"], sort_keys=True) for s in scs.values()}) == len(scs)


def test_unseen_attacks_are_the_fixed_ones():
    scs = [s for _, s in scenarios() if s["capture_set"] == "P4-29"]
    pick = lambda row: {(s["pair"]["device_id"], s["attack_family"]) for s in scs if s["p4_row"] == row}
    assert pick("unseen_after") == {("smart-plug-02", "flood_tcp"), ("camera-01", "scan_host"), ("thermostat-01", "mqtt_auth_abuse")}
    assert pick("unseen_inside") == {("smart-plug-02", "scan_port"), ("camera-01", "flood_udp"), ("thermostat-01", "mqtt_topic_abuse")}
    for s in scs:
        if s["p4_row"].startswith("unseen"):
            start = s["label_windows"][0]["start_offset_s"]
            assert start == (340 if s["p4_row"] == "unseen_after" else 120) and duration(s) >= 420
        if s["p4_row"] == "benign":
            assert duration(s) >= 900 and s["label_windows"] == [] and float(s["env"]["THERMO_TOPIC_CHANGE_S"]) > 300


def test_attack_targets_stay_in_the_lab_and_smoke_uses_another_seed():
    for name, s in [*scenarios(), *smoke()]:
        for k, v in s["env"].items():
            if re.search(r"TARGET_IP|SWEEP_CIDRS", k) and v:
                attack.lab_only(v)
    sm = dict(smoke())
    assert len(sm) == 3 and all(n.startswith("smoke_p4_") and s["capture_set"] == "SMOKE-P4" and s["smoke"] for n, s in sm.items())
    assert {s["env"]["ATTACK_SEED"] for s in sm.values()} == {"99"}
    assert not [v for s in sm.values() for k, v in s["env"].items() if k.endswith("SEED") and v in ("29", "31")]
