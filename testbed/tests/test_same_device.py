"""Condition D scenarios and the attack-window resolver on a device that logs its own cycles."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in ("testbed/orchestration", "feature-extractor/python"):
    sys.path.insert(0, str(ROOT / p))
import label_join  # noqa: E402
import run_experiment  # noqa: E402
from make_same_device import PAIRS, same_device  # noqa: E402


def test_sets_match_the_protocol():
    scs = [same_device(*p, 19)[1] for p in PAIRS]
    assert [s["pair"]["role"] for s in scs] == ["new"] * 7 + ["control"] * 2
    for s in scs:
        assert "attacker-01" not in [d["device_id"] for d in s["devices"]]
        assert s["label_windows"][0]["attacker_port_range"] == [1024, 32767]
    rates = {s["attack_family"]: v for s in scs for k, v in s["env"].items() if k.endswith("RATE_PPS")}
    assert (rates["flood_tcp"], rates["flood_udp"], rates["flood_icmp"]) == ("21", "25", "22")


def test_idle_events_are_not_the_attack_window(tmp_path):
    ev = lambda ts, name: json.dumps({"ts": ts, "device_id": "temp-sensor-01", "event": name})
    logs = tmp_path / "dataset/raw/x/logs"
    logs.mkdir(parents=True)
    (logs / "temp-sensor-01.log").write_text("\n".join(
        [ev(1, "idle_begin"), ev(2, "idle_end"), ev(60, "flood_begin"), ev(70, "flood_end"), ev(90, "reconnect_begin"), ev(91, "idle_end")]))
    sc = same_device(*PAIRS[2], 19)[1]
    w = run_experiment.resolve_label_windows(sc, logs, 0)[0]
    assert (w["start_ts"], w["end_ts"]) == (60, 70)
    assert label_join.log_window("x", "temp-sensor-01", tmp_path) == (60, 70)
