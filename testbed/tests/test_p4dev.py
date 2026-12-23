"""Phase 4 development captures: known devices only, development seeds, longer than the 300 s observation time."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testbed/orchestration"))
from make_p4dev import scenarios  # noqa: E402

KNOWN = {"temp-sensor-01", "smart-plug-01", "plc-01", "plc-poller-01", "coap-sensor-01", "coap-client-01",
         "attacker-01", "broker", "gateway"}


def test_twelve_captures_known_devices_development_seeds():
    scs = dict(scenarios())
    assert len(scs) == 12 and all(n.startswith("p4dev_") for n in scs)
    for name, s in scs.items():
        assert {d["device_id"] for d in s["devices"]} <= KNOWN, name
        assert s["capture_set"] in ("P4DEV7", "P4DEV11", "P4DEV13")
        dur = int(s["description"].split("--duration ")[1].split(".")[0])
        if s["attack_family"] == "none":
            assert dur == 900 and s["label_windows"] == [] and s["env"]["ATTACK_FAMILY"] == "none"
            assert int(s["env"]["ATTACK_START_OFFSET_S"]) + int(s["env"]["ATTACK_BENIGN_AFTER_S"]) >= 890
        else:
            w = s["label_windows"][0]
            assert dur == 450 and (w["start_offset_s"], w["end_offset_s"]) == (340, 360)


def test_attack_pairs():
    pairs = {(s["pair"]["device_id"], s["attack_family"]) for _, s in scenarios() if s["attack_family"] != "none"}
    assert pairs == {("smart-plug-01", "flood_tcp"), ("plc-poller-01", "scan_port"), ("temp-sensor-01", "mqtt_auth_abuse")}
