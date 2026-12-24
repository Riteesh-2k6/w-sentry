"""E-P5-1 scenarios: the table of experiments/configs/p5_protocol.md. Generated, never recorded here."""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in ("testbed/orchestration", "testbed/attackers"):
    sys.path.insert(0, str(ROOT / p))
import attack  # noqa: E402
import run_experiment  # noqa: E402
from make_p4_eval import scenarios as p4_scenarios  # noqa: E402
from make_p5_eval import scenarios, smoke  # noqa: E402

FAMILIES = {"flood_tcp", "flood_udp", "scan_port", "mqtt_auth_abuse", "mqtt_topic_abuse"}
duration = lambda s: int(re.search(r"--duration (\d+)", s["description"]).group(1))
device_seeds = lambda s: [v for k, v in s["env"].items() if k.endswith("_SEED") and k != "ATTACK_SEED"]


def test_each_set_is_the_table():
    scs = dict(scenarios())
    for seed in (37, 41):
        mine = {n: s for n, s in scs.items() if s["capture_set"] == f"P5-{seed}"}
        assert set(mine) == {f"p5_s{seed}_benign_r{r}" for r in (1, 2)} | {f"p5_s{seed}_{f}_r{r}" for f in FAMILIES for r in (1, 2)}
        for s in mine.values():
            ids = {d["device_id"]: d["ip"] for d in s["devices"]}
            assert ids["smart-plug-02"] == "10.10.1.13" and ids["smart-plug-03"] == "10.10.1.16" and ids["smart-plug-01"] == "10.10.1.12"
            assert not {"attacker-01", "camera-01", "thermostat-01", "media-sink-01"} & set(ids)
            assert s["compose_override"] == "p5" and s["p5_row"] in ("benign", "attack")
            attacks = {k for k, v in s["env"].items() if "ATTACK_FAMILY" in k and v}
            if s["p5_row"] == "benign":
                assert duration(s) == 900 and s["label_windows"] == [] and not attacks
            else:
                w, = s["label_windows"]
                assert duration(s) == 450 and attacks == {"PLUG_ATTACK_FAMILY"}
                assert (w["start_offset_s"], w["end_offset_s"], w["attacker_ip"]) == (340, 360, "10.10.1.12")
                assert s["env"]["PLUG_ATTACK_START_OFFSET_S"] == "340" and s["env"]["PLUG_ATTACK_DURATION_S"] == "20"
        assert {mine[f"p5_s{seed}_scan_port_r1"]["env"][f"PLUG_ATTACK_SCAN_PORT_{k}"] for k in ("LO", "HI")} == {"1700", "2699"}
        assert mine[f"p5_s{seed}_mqtt_topic_abuse_r1"]["env"]["PLUG_ATTACK_CLIENT_ID"] == "smart-plug-01-x"
        for f in FAMILIES:
            assert len({mine[f"p5_s{seed}_{f}_r{r}"]["env"]["ATTACK_SEED"] for r in (1, 2)}) == 2


def test_no_capture_replays_a_device_schedule_of_another():
    p5 = [s for _, s in [*scenarios(), *smoke()]]
    seeds = [v for s in p5 for v in device_seeds(s)]
    assert len(seeds) == len(set(seeds))
    assert not set(seeds) & {v for _, s in p4_scenarios() for v in device_seeds(s)}


def test_smoke_and_lab_targets():
    sm = dict(smoke())
    assert {s["attack_family"] for s in sm.values()} == FAMILIES and len(sm) == 5
    assert all(n.startswith("smoke_p5_") and s["smoke"] and duration(s) == 150 and s["env"]["ATTACK_SEED"] == "99"
               and s["label_windows"][0]["start_offset_s"] == 60 for n, s in sm.items())
    for _, s in [*scenarios(), *smoke()]:
        for k, v in s["env"].items():
            if "TARGET_IP" in k:
                attack.lab_only(v)


def test_committed_files_are_the_generator_output_and_the_row_reaches_the_manifest():
    for sid, s in [*scenarios(), *smoke()]:
        assert json.loads((ROOT / "testbed/scenarios" / f"{sid}.json").read_text()) == s
    assert "p5_row" in run_experiment.COPIED_KEYS


def test_compose_override_values():
    yaml = pytest.importorskip("yaml")
    net = ROOT / "testbed/network"
    p5 = yaml.safe_load((net / "docker-compose.p5.yml").read_text())["services"]
    e = p5["smart-plug-03"]["environment"]
    assert (e["DEVICE_ID"], e["PERIOD_S"], e["JITTER"], e["P_RECONNECT"], e["RECONNECT_GAP_S"], e["P_SELFCMD"], e["SEED"]) == \
        ("smart-plug-03", "1.0", "0.3", "0.7", "0.2-1.0", "0.3", "${PLUG3_SEED:-10}")
    assert p5["smart-plug-03"]["networks"] == {"iot_lan": {"ipv4_address": "10.10.1.16"}}
    assert "attack" not in p5["smart-plug-03"]["command"][-1] and "discovery" not in p5["smart-plug-03"]["command"][-1]
    assert p5["smart-plug-02"]["extends"] == {"file": "docker-compose.p4.yml", "service": "smart-plug-02"}
    same = yaml.safe_load((net / "docker-compose.same-device.yml").read_text())["services"]["smart-plug-01"]["environment"]
    assert p5["smart-plug-01"]["environment"] == same

