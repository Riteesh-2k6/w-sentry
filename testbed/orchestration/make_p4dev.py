"""Phase 4 development captures: known devices, seeds 7/11/13, longer than the 300 s observation time
(experiments/configs/p4_protocol.md). Development data only, never evaluation.

    python testbed/orchestration/make_p4dev.py     # testbed/scenarios/p4dev_*.json

Per seed: one 900 s benign capture (phase-3 controls, attacker-01's benign phases over the whole capture) and three
450 s condition-D captures whose 20 s attack starts 340 s after the attacker code starts.
"""
import re

from make_identity_v3 import BROKER, PLC, scenario
from make_same_device import same_device, write

SEEDS = (7, 11, 13)
# family, host, target, duration_s, rate, port, extra; scan_port covers 1000 ports so that it lasts 20 s at 50/s
PAIRS = [
    ("flood_tcp", "smart-plug-01", BROKER, 20, "21", "1883", {}),
    ("scan_port", "plc-poller-01", PLC, 20, "50", None, {"SCAN_PORT_LO": "400", "SCAN_PORT_HI": "1399"}),
    ("mqtt_auth_abuse", "temp-sensor-01", BROKER, 20, "10", "1884", {}),
]


def scenarios():
    for seed in SEEDS:
        _, sc = scenario("benign_all_devices_v3", seed)
        sid = f"p4dev_benign_s{seed}"
        sc["env"].update(ATTACK_START_OFFSET_S="440", ATTACK_BENIGN_AFTER_S="460")
        sc.update(scenario_id=sid, condition="DEV", capture_set=f"P4DEV{seed}",
                  description=f"Phase 4 development capture, never evaluation: benign, all known devices, seed {seed}. "
                              "Run with --duration 900.")
        yield sid, sc
        for pair in PAIRS:
            _, sc = same_device("control", *pair, seed, pre=340)
            family, host = pair[0], pair[1].rsplit("-", 1)[0]
            sid = f"p4dev_{family}_{host}_s{seed}"
            sc.update(scenario_id=sid, capture_set=f"P4DEV{seed}", pair={**sc["pair"], "role": "development"},
                      description=f"Phase 4 development capture, never evaluation: {pair[1]} runs {family} while its "
                                  f"workload goes on, seed {seed}. Run with --duration 450.")
            yield sid, sc


if __name__ == "__main__":
    for sid, sc in scenarios():
        write(sid, sc)
