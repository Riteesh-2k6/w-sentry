"""The Phase 4 evaluation scenarios, seeds 29 and 31: the table of experiments/configs/p4_protocol.md, section 1.
This only writes files. Recording them is a separate step.

    python testbed/orchestration/make_p4_eval.py   # testbed/scenarios/p4_s29_*.json, p4_s31_*.json, smoke_p4_*.json

Per set: 21 captures of the known attacker (condition A, each family three times), the 9 condition-D pairs, one
900 s benign capture with all devices and the three unseen ones, and one attack by each unseen device after and
one inside its 300 s observation time. Repeat r of a capture uses device and attack seeds offset by 100 * (r - 1).
"""
import re

from make_identity_v3 import BROKER, SP, scenario
from make_independent import independent
from make_same_device import PAIRS, same_device, write

SEEDS = (29, 31)
SMOKE_SEED = 99
FAMILY_NAMES = ["attack_syn_flood_v3", "attack_flood_udp_v3", "attack_flood_icmp_v3", "attack_port_scan_v3",
                "attack_scan_host_v3", "attack_mqtt_auth_abuse_v3", "attack_mqtt_topic_abuse_v3"]
SINK = "10.10.2.42"
SWEEP = f"10.10.1.0/24,{BROKER}/32"
NEW = {"smart-plug-02": ("smart_plug", "10.10.1.13", "mqtt", "PLUG2", 7),
       "camera-01": ("camera", "10.10.1.14", "tcp", "CAMERA", 8),
       "thermostat-01": ("thermostat", "10.10.1.15", "mqtt", "THERMO", 9),
       "media-sink-01": ("media_sink", SINK, "tcp", None, None)}
# device, family, start_s, target, rate, port, extra; every attack lasts 20 s, the sweep 30 s as in M3 (it reaches about
# 15 of the 25 probes/s requested, and the broker ping comes last)
UNSEEN = {
    "unseen_after": [("smart-plug-02", "flood_tcp", 340, BROKER, "21", "1883", {}),
                     ("camera-01", "scan_host", 340, SWEEP, "25", None, {"SWEEP_CIDRS": SWEEP, "SWEEP_ROUNDS": "2"}),
                     ("thermostat-01", "mqtt_auth_abuse", 340, BROKER, "10", "1884", {})],
    "unseen_inside": [("smart-plug-02", "scan_port", 120, BROKER, "50", None, {"SCAN_PORT_LO": "1700", "SCAN_PORT_HI": "2699"}),
                      ("camera-01", "flood_udp", 120, BROKER, "25", "9999", {}),
                      ("thermostat-01", "mqtt_topic_abuse", 120, BROKER, "3", "1883", {"CLIENT_ID": "thermostat-01-x"})],
}


def with_new_devices(sc, seed):
    """Add the three unseen devices and the sink to a scenario (compose override p4)."""
    at = next(i for i, d in enumerate(sc["devices"]) if d["role"] == "mqtt_broker")
    sc["devices"] = sc["devices"][:at] + [{"device_id": k, "role": v[0], "ip": v[1], "protocols": [v[2]]}
                                          for k, v in NEW.items()] + sc["devices"][at:]
    sc["env"].update({f"{v[3]}_SEED": str(10 * seed + v[4]) for v in NEW.values() if v[3]})
    sc["compose_override"] = "p4"


def benign(seed):
    _, sc = scenario("benign_all_devices_v3", seed)
    # 700: the attacker's benign phases outlast the capture and its stop sequence
    sc["env"].update(ATTACK_START_OFFSET_S="440", ATTACK_BENIGN_AFTER_S="700", THERMO_TOPIC_CHANGE_S="450")
    with_new_devices(sc, seed)
    sc.update(condition="P4", p4_row="benign",
              description=f"Phase 4 evaluation, seed {seed}: benign, all devices and the three unseen ones; the thermostat "
                          "moves its reports to another topic of its own namespace at 450 s. Run with --duration 900.")
    return sc


def unseen(row, seed, spec, start=None):
    host, family, start_s, target, rate, port, extra = spec
    start = start or start_s
    dur = 30 if family == "scan_host" else 20
    # the known devices' workload of condition D (no attacker-01), then the three unseen devices
    _, sc = same_device(*PAIRS[0], seed)
    sc["env"] = {k: v for k, v in sc["env"].items() if "ATTACK" not in k}
    with_new_devices(sc, seed)
    role, ip, _, prefix, _ = NEW[host]
    attack = {"FAMILY": family, "TARGET_IP": BROKER, "START_OFFSET_S": str(start), "DURATION_S": str(dur), "RATE_PPS": rate,
              "SPORTS": SP, **({"TARGET_PORT": port} if port else {}), **extra}
    sc["env"].update({f"{prefix}_ATTACK_{k}": v for k, v in attack.items() if k not in ("DURATION_S", "SPORTS")})
    sc["env"].update({f"{prefix}_ATTACK_DURATION_S": str(dur), f"{prefix}_ATTACK_SPORTS": SP, "ATTACK_SEED": str(seed)})
    sc.update(attack_family=family, condition="P4", p4_row=row, pair={"role": "unseen", "device_id": host, "family": family},
              label_windows=[{"start_offset_s": start, "end_offset_s": start + dur, "attacker_ip": ip, "target_ip": target,
                              "label": family, "attacker_port_range": sc["label_windows"][0]["attacker_port_range"]}],
              attacker_identity={"device_id": host, "ip": ip, "mqtt_client_id": extra.get("CLIENT_ID", host),
                                 "mac": "docker-assigned"},
              description=f"Phase 4 evaluation, seed {seed}: unseen device {host} runs {family} while its workload goes on, "
                          f"{row.split('_')[1]} its observation time. Run with --duration 450.")
    return sc


def repeat_seeds(sc, seed, r):
    """Distinct behaviour for the three repeats of a family within one set."""
    for i, k in enumerate(["SENSOR", "PLUG", "PLC", "POLLER", "COAP", "COAP_CLIENT"], start=1):
        sc["env"][f"{k}_SEED"] = str(10 * seed + i + 100 * (r - 1))
    sc["env"]["ATTACK_SEED"] = str(seed + 100 * (r - 1))


def own_schedule(sc, n):
    """The benign capture and the six unseen-device attacks of a set must not replay one schedule: 1000 * n on
    every device seed of capture n in generator order. ATTACK_SEED stays."""
    sc["env"].update({k: str(int(v) + 1000 * n) for k, v in sc["env"].items() if k.endswith("_SEED") and k != "ATTACK_SEED"})
    return sc


def scenarios():
    for seed in SEEDS:
        out = {}
        for name in FAMILY_NAMES:
            for r in (1, 2, 3):
                _, sc = independent(name, seed, "a")
                repeat_seeds(sc, seed, r)
                sc.update(p4_row="known_attacker",
                          description=f"Phase 4 evaluation, seed {seed}, repeat {r}. " + sc["description"])
                out[f"{sc['attack_family']}_r{r}"] = sc
        for pair in PAIRS:
            sid, sc = same_device(*pair, seed)
            sc.update(p4_row="same_device")
            out[re.sub(r"_s\d+_d$", "", sid)] = sc
        out["benign"] = benign(seed)  # n = 0 of own_schedule
        for n, (row, spec) in enumerate(((r, s) for r, specs in UNSEEN.items() for s in specs), start=1):
            out[f"{row}_{spec[1]}_{spec[0]}"] = own_schedule(unseen(row, seed, spec), n)
        for name, sc in out.items():
            sid = f"p4_s{seed}_{name}"
            sc.update(scenario_id=sid, capture_set=f"P4-{seed}")
            yield sid, sc


def smoke():
    """Plumbing only, seed 99: one 150 s capture for each of the six unseen-device attacks, started at 60 s."""
    for row, specs in UNSEEN.items():
        for spec in specs:
            sc = unseen(row, SMOKE_SEED, spec, start=60)
            sid = f"smoke_p4_{row}_{spec[0]}"
            sc.update(scenario_id=sid, capture_set="SMOKE-P4", smoke=True,
                      description=f"Smoke run, not data: {spec[0]} works and runs {spec[1]}, seed {SMOKE_SEED}. Run with --duration 150.")
            yield sid, sc


if __name__ == "__main__":
    for sid, sc in [*scenarios(), *smoke()]:
        write(sid, sc)
