"""The E-P5-1 scenarios, seeds 37 and 41 (experiments/configs/p5_protocol.md). This only writes files.

    python testbed/orchestration/make_p5_eval.py   # testbed/scenarios/p5_s37_*.json, p5_s41_*.json, smoke_p5_*.json

Per set: two 900 s benign captures and each of five families twice, run by smart-plug-01 at 340 s of 450. The
devices of condition D work in every capture, and smart-plug-02 and smart-plug-03 with them.
"""
from make_identity_v3 import BROKER, SP
from make_same_device import PAIRS, same_device, write

SEEDS = (37, 41)
SMOKE_SEED = 99
NEW = {"smart-plug-02": ("10.10.1.13", "PLUG2", 7), "smart-plug-03": ("10.10.1.16", "PLUG3", 10)}
# family: rate, port, extra; rates, targets and ports as smart-plug-01 (M3, condition D) or the Phase 4 unseen devices
FAMILIES = {"flood_tcp": ("21", "1883", {}),
            "flood_udp": ("25", "9999", {}),
            "scan_port": ("50", None, {"SCAN_PORT_LO": "1700", "SCAN_PORT_HI": "2699"}),
            "mqtt_auth_abuse": ("10", "1884", {}),
            "mqtt_topic_abuse": ("3", "1883", {"CLIENT_ID": "smart-plug-01-x"})}


def capture(seed, n, family=None, r=1, start=340):
    """Capture number n of a set. Device seeds are 10 * seed + device index + 1000 * n, so no two captures
    replay one schedule; the attack seed is seed + 100 * (r - 1)."""
    _, sc = same_device(*PAIRS[0], seed)  # the condition-D workload; its attack is removed
    sc["env"] = {k: v for k, v in sc["env"].items() if "ATTACK" not in k}
    at = next(i for i, d in enumerate(sc["devices"]) if d["role"] == "mqtt_broker")
    sc["devices"] = sc["devices"][:at] + [{"device_id": k, "role": "smart_plug", "ip": ip, "protocols": ["mqtt"]}
                                          for k, (ip, _, _) in NEW.items()] + sc["devices"][at:]
    sc["env"].update({f"{prefix}_SEED": str(10 * seed + i) for _, prefix, i in NEW.values()})
    sc["env"] = {k: str(int(v) + 1000 * n) if k.endswith("_SEED") else v for k, v in sc["env"].items()}
    sc["env"]["ATTACK_SEED"] = str(seed + 100 * (r - 1))
    for k in ("pair", "attacker_identity"):
        del sc[k]
    sc.update(compose_override="p5", condition="P5", p5_row="benign", attack_family="none", label_windows=[])
    if not family:
        sc["description"] = (f"E-P5-1, seed {seed}, repeat {r}: benign, the devices of condition D, smart-plug-02 "
                             "and smart-plug-03. Run with --duration 900.")
        return sc
    rate, port, extra = FAMILIES[family]
    attack = {"ATTACK_FAMILY": family, "ATTACK_TARGET_IP": BROKER, "ATTACK_START_OFFSET_S": str(start),
              "ATTACK_DURATION_S": "20", "ATTACK_RATE_PPS": rate, "ATTACK_SPORTS": SP,
              **({"ATTACK_TARGET_PORT": port} if port else {}), **{f"ATTACK_{k}": v for k, v in extra.items()}}
    sc["env"].update({f"PLUG_{k}": v for k, v in attack.items()})
    sc.update(condition="D", p5_row="attack", attack_family=family,  # "D": the checker's host-workload checks apply
              pair={"role": "p5", "device_id": "smart-plug-01", "family": family},
              attacker_identity={"device_id": "smart-plug-01", "ip": "10.10.1.12",
                                 "mqtt_client_id": extra.get("CLIENT_ID", "smart-plug-01"), "mac": "docker-assigned"},
              label_windows=[{"start_offset_s": start, "end_offset_s": start + 20, "attacker_ip": "10.10.1.12",
                              "target_ip": BROKER, "label": family, "attacker_port_range": [int(x) for x in SP.split("-")]}],
              description=f"E-P5-1, seed {seed}, repeat {r}: smart-plug-01 runs {family} while its workload goes on. "
                          "Run with --duration 450.")
    return sc


def named(sid, sc, capture_set):
    sc.update(scenario_id=sid, capture_set=capture_set)
    return sid, sc


def scenarios():
    for seed in SEEDS:
        rows = [(f, r) for f in (None, *FAMILIES) for r in (1, 2)]
        for n, (family, r) in enumerate(rows, start=1):
            yield named(f"p5_s{seed}_{family or 'benign'}_r{r}", capture(seed, n, family, r), f"P5-{seed}")


def smoke():
    """Plumbing only, seed 99: one 150 s capture per attack family, started at 60 s."""
    for n, family in enumerate(FAMILIES, start=1):
        sc = capture(SMOKE_SEED, n, family, start=60)
        sc.update(smoke=True, description=f"Smoke run, not data: smart-plug-01 runs {family} with all three plugs, "
                                          f"seed {SMOKE_SEED}. Run with --duration 150.")
        yield named(f"smoke_p5_{family}", sc, "SMOKE-P5")


if __name__ == "__main__":
    for sid, sc in [*scenarios(), *smoke()]:
        write(sid, sc)
