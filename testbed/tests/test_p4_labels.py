"""Every Phase 4 label window must say what the attacking device is told to do; committed JSON = generator output."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testbed/orchestration"))
from make_p4_eval import scenarios, smoke  # noqa: E402

PREFIX = {"attacker-01": "", "temp-sensor-01": "SENSOR_", "smart-plug-01": "PLUG_", "plc-poller-01": "POLLER_",
          "smart-plug-02": "PLUG2_", "camera-01": "CAMERA_", "thermostat-01": "THERMO_"}
ALL = dict([*scenarios(), *smoke()])
ATTACKS = {n: s for n, s in ALL.items() if s["label_windows"]}
UNSEEN = {"smart-plug-02", "camera-01", "thermostat-01"}


def check_window(sc):
    env = sc["env"]
    active = [d for d, p in PREFIX.items() if env.get(f"{p}ATTACK_FAMILY", "none") not in ("", "none")]
    assert len(active) == 1 and len(sc["label_windows"]) == 1
    get = lambda k: env.get(f"{PREFIX[active[0]]}ATTACK_{k}")
    w = sc["label_windows"][0]
    start = int(get("START_OFFSET_S"))
    assert w["label"] == get("FAMILY") == sc["attack_family"]
    assert w["attacker_ip"] == next(d["ip"] for d in sc["devices"] if d["device_id"] == active[0])
    assert w["target_ip"] == (get("SWEEP_CIDRS") if w["label"] == "scan_host" else get("TARGET_IP"))
    assert (w["start_offset_s"], w["end_offset_s"]) == (start, start + int(get("DURATION_S")))
    sports = get("SPORTS")
    assert w.get("attacker_port_range") == (sports and [int(p) for p in sports.split("-")])


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_window_matches_the_attacking_device(name):
    check_window(ATTACKS[name])


def broken(change):
    sc = copy.deepcopy(ATTACKS["p4_s29_unseen_after_scan_host_camera-01"])
    change(sc, sc["label_windows"][0])
    return sc


@pytest.mark.parametrize("change", [
    lambda sc, w: w.update(attacker_ip="10.10.1.13"),
    lambda sc, w: w.update(end_offset_s=w["end_offset_s"] + 60),
    lambda sc, w: sc["env"].update(CAMERA_ATTACK_START_OFFSET_S="120"),
    lambda sc, w: w.pop("attacker_port_range"),
], ids=["wrong_attacker_ip", "window_60s_too_long", "env_start_differs", "missing_port_range"])
def test_the_window_check_catches(change):
    with pytest.raises(AssertionError):
        check_window(broken(change))


def test_committed_json_is_the_generator_output():
    folder = ROOT / "testbed/scenarios"
    assert {p.stem for g in ("p4_s*.json", "smoke_p4_*.json") for p in folder.glob(g)} == set(ALL)
    for name, sc in ALL.items():
        assert json.loads((folder / f"{name}.json").read_text(encoding="utf-8")) == sc, name


@pytest.mark.parametrize("seed", [29, 31])
def test_captures_with_unseen_devices_share_no_device_seed(seed):
    mine = [s for _, s in scenarios() if s["capture_set"] == f"P4-{seed}" and UNSEEN & {d["device_id"] for d in s["devices"]}]
    keys = [k for k in mine[0]["env"] if k.endswith("_SEED") and k != "ATTACK_SEED"]
    seeds = [s["env"][k] for s in mine for k in keys]
    assert len(mine) == 7 and len(keys) == 9 and len(set(seeds)) == len(seeds) == 63


def test_camera_sweep_lasts_as_in_m3_and_smoke_covers_all_six():
    assert ATTACKS["p4_s29_unseen_after_scan_host_camera-01"]["label_windows"][0]["end_offset_s"] == 370
    assert len(dict(smoke())) == 6
    assert float(ALL["p4_s29_benign"]["env"]["ATTACK_BENIGN_AFTER_S"]) == 700


def test_the_port_scan_reaches_the_brokers_open_ports_within_20_s():
    """About 40 ports/s are achieved (p4dev), so only the first 700 or so of the range are tried."""
    env = ATTACKS["p4_s29_unseen_inside_scan_port_smart-plug-02"]["env"]
    assert int(env["PLUG2_ATTACK_SCAN_PORT_LO"]) <= 1883 < int(env["PLUG2_ATTACK_SCAN_PORT_LO"]) + 700
