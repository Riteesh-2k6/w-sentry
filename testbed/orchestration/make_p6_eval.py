"""The Phase 6 scenarios, seeds 43 and 47, after docs/phase6/seed-rule.md. This only writes files.

    python testbed/orchestration/make_p6_eval.py   # testbed/scenarios/p6_s43_*.json, p6_s47_*.json, smoke_p6_*.json

Per set: 14 captures of 960 s in which four new devices attack once each, at different times, and two benign ones of
1800 s. Each device runs all seven families at the usual setting and at a tenth of it, once per set.
"""
import random

from make_identity_v3 import BROKER, SP, SPORTS
from make_same_device import PAIRS, SWEEP, same_device, write

SEEDS = (43, 47)
SMOKE_SEED = 99
NEW = {"door-sensor-01": ("door_sensor", "10.10.1.41", "DOOR", 11), "voice-assistant-01": ("voice_assistant", "10.10.1.42", "VOICE", 12),
       "energy-meter-01": ("energy_meter", "10.10.1.43", "METER", 13), "lamp-01": ("lamp", "10.10.1.44", "LAMP", 14)}
# family: usual rate, port, extra; the settings of make_p5_eval.py and, for the two families it left out, of condition D
FAMILIES = {"flood_tcp": (21, "1883", {}),
            "flood_udp": (25, "9999", {}),
            "flood_icmp": (22, None, {}),
            "scan_port": (50, None, {"SCAN_PORT_LO": "1700", "SCAN_PORT_HI": "2699"}),
            "scan_host": (25, None, {"SWEEP_CIDRS": SWEEP, "SWEEP_ROUNDS": "2"}),
            "mqtt_auth_abuse": (10, "1884", {}),
            "mqtt_topic_abuse": (3, "1883", {})}
ATTACKS = [(f, level) for level in ("usual", "tenth") for f in FAMILIES]
ATTACK_S, BENIGN_S = 960, 1800


def times(seed, n, attacks=True, lo=360, hi=900, apart=90, rare=(10, 910)):
    """({device: attack start}, {device: rare start}), seconds after the start of the containers."""
    rng, start = random.Random(f"p6-{seed}-{n}"), {}
    if attacks:
        order = list(NEW)
        rng.shuffle(order)
        while True:
            at = sorted(rng.uniform(lo, hi) for _ in NEW)
            if min(b - a for a, b in zip(at, at[1:])) >= apart:
                break
        start = {d: round(t, 1) for d, t in zip(order, at)}
    out = {}
    for d in NEW:
        while True:
            out[d] = round(rng.uniform(*rare), 1)
            if d not in start or abs(out[d] - start[d]) >= 60:
                break
    return start, out


def capture(seed, n, attacks=True, **draw):
    """Capture n of a set: 1 to 14 with attacks, 15 and 16 benign."""
    _, sc = same_device(*PAIRS[0], seed)  # the condition-D workload; its attack is removed
    env = {k: v for k, v in sc["env"].items() if "ATTACK" not in k}
    at = next(i for i, d in enumerate(sc["devices"]) if d["role"] == "mqtt_broker")
    new = {**{d: v[:2] for d, v in NEW.items()}, "smart-plug-02": ("smart_plug", "10.10.1.13"), "cloud-01": ("cloud_stub", "10.10.2.43")}
    sc["devices"] = sc["devices"][:at] + [{"device_id": d, "role": role, "ip": ip, "protocols": ["tcp" if d == "cloud-01" else "mqtt"]}
                                          for d, (role, ip) in new.items()] + sc["devices"][at:]
    env.update({"PLUG2_SEED": str(10 * seed + 7), **{f"{p}_SEED": str(10 * seed + i) for _, _, p, i in NEW.values()}})
    env = {k: str(int(v) + 1000 * n) if k.endswith("_SEED") else v for k, v in env.items()}
    env["ATTACK_SEED"] = str(seed + 100 * (n - 1))
    start, rare = times(seed, n, attacks, **draw)
    windows, plan = [], []
    for d, (dev, (_, ip, prefix, _)) in enumerate(NEW.items()):
        env[f"{prefix}_RARE_AT_S"] = str(rare[dev])
        if not attacks:
            continue
        family, level = ATTACKS[(n - 1 + 4 * d) % len(ATTACKS)]
        rate, port, extra = FAMILIES[family]
        secs, rate = 30 if family == "scan_host" else 20, rate if level == "usual" else rate / 10
        client = dev + "-x" if family == "mqtt_topic_abuse" else dev
        env.update({f"{prefix}_ATTACK_{k}": v for k, v in {
            "FAMILY": family, "TARGET_IP": BROKER, "START_OFFSET_S": str(start[dev]), "DURATION_S": str(secs), "RATE_PPS": f"{rate:g}",
            "SPORTS": SP, **({"TARGET_PORT": port} if port else {}), **({"CLIENT_ID": client} if client != dev else {}), **extra}.items()})
        plan.append({"device_id": dev, "family": family, "level": level, "rate": rate, "start_s": start[dev], "mqtt_client_id": client})
        windows.append({"start_offset_s": start[dev], "end_offset_s": round(start[dev] + secs, 1), "attacker_ip": ip,
                        "target_ip": SWEEP if family == "scan_host" else BROKER, "label": family, "attacker_port_range": SPORTS})
    for k in ("pair", "attacker_identity"):
        del sc[k]
    secs = ATTACK_S if attacks else BENIGN_S
    sc.update(env=env, compose_override="p6", condition="P6", p6_row="attack" if attacks else "benign", attacks=plan, label_windows=windows,
              attack_family="several" if attacks else "none", scenario_id=f"p6_s{seed}_{n:02d}", capture_set=f"P6-{seed}",
              description=f"Phase 6, seed {seed}, capture {n}: " + ("; ".join(f"{a['device_id']} {a['family']} {a['level']}" for a in plan) or "benign")
              + f". Run with --duration {secs}.")
    return sc


def scenarios():
    for seed in SEEDS:
        for n in range(1, 17):
            sc = capture(seed, n, attacks=n <= 14, **({} if n <= 14 else {"rare": (10, 1750)}))
            yield sc["scenario_id"], sc


def smoke():
    """Plumbing only, seed 99, never scored: four captures of 240 s that run all 14 attacks at least once, and a rehearsal of full length."""
    for n in (1, 2, 3, 4):
        sc = capture(SMOKE_SEED, n, lo=60, hi=190, apart=35, rare=(10, 200))
        sc.update(scenario_id=f"smoke_p6_{n}", capture_set="SMOKE-P6", smoke=True,
                  description="Smoke run, not data. " + sc["description"].replace("960", "240"))
        yield sc["scenario_id"], sc
    sc = capture(SMOKE_SEED, 5)
    sc.update(scenario_id="smoke_p6_full", capture_set="SMOKE-P6", smoke=True, description="Smoke run, not data. " + sc["description"])
    yield sc["scenario_id"], sc


if __name__ == "__main__":
    for sid, sc in [*scenarios(), *smoke()]:
        write(sid, sc)
