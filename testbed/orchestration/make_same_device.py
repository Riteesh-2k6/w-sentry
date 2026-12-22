"""Write the condition D scenarios: existing devices attack under their own address while they keep working
(experiments/configs/m3_same_device_protocol.md, registered 204ed2f, addendum fc200b6).

    python testbed/orchestration/make_same_device.py     # testbed/scenarios/d_*_s19_d.json ... and smoke_d_*

Sets D19 and D23: seven new (device, family) pairs and two controls whose pair training has. Workload, targets,
durations and attack tools are those of the phase-3 scenario of the family; no attacker-01 container. Floods
request the rates phase 3 achieved (UDP 25, ICMP 22, SYN 21 packets/s). Every window carries
attacker_port_range [1024, 32767], so the host's own sessions (kernel ports) stay benign at flow level.
"""
import json
import re

from make_identity_v3 import BROKER, PLC, PRE, ROOT, SP, SPORTS, scenario

SEEDS = (19, 23)
SWEEP = "10.10.1.0/24,10.10.2.10/32"
HOSTS = {"smart-plug-01": ("PLUG", "10.10.1.12"), "temp-sensor-01": ("SENSOR", "10.10.1.11"), "plc-poller-01": ("POLLER", "10.10.2.22")}

# role, family, host, target, duration_s, rate, port (None: no port), extra attack settings
PAIRS = [
    ("new", "flood_tcp", "plc-poller-01", PLC, 10, "21", "502", {}),
    ("new", "flood_udp", "smart-plug-01", BROKER, 20, "25", "9999", {}),
    ("new", "flood_icmp", "temp-sensor-01", BROKER, 10, "22", None, {}),
    ("new", "scan_port", "smart-plug-01", BROKER, 10, "50", None, {"SCAN_PORT_LO": "1700", "SCAN_PORT_HI": "1899"}),
    ("new", "scan_host", "temp-sensor-01", SWEEP, 30, "25", None, {"SWEEP_CIDRS": SWEEP, "SWEEP_ROUNDS": "2"}),
    ("new", "mqtt_auth_abuse", "temp-sensor-01", BROKER, 20, "10", "1884", {}),
    ("new", "mqtt_topic_abuse", "smart-plug-01", BROKER, 20, "3", "1883", {"CLIENT_ID": "smart-plug-01-x"}),
    ("control", "flood_tcp", "smart-plug-01", BROKER, 10, "21", "1883", {}),
    ("control", "scan_port", "plc-poller-01", PLC, 10, "50", None, {"SCAN_PORT_LO": "400", "SCAN_PORT_HI": "599"}),
]


def same_device(role, family, host, target, duration, rate, port, extra, seed, pre=PRE, tag=""):
    prefix, ip = HOSTS[host]
    # the benign phase-3 scenario of this seed without attacker-01: same workload, same device seeds
    _, sc = scenario("benign_all_devices_v3", seed)
    env = {k: v for k, v in sc["env"].items() if not k.startswith("ATTACK_")}
    attack = {"FAMILY": family, "TARGET_IP": PLC if target == PLC else BROKER, "START_OFFSET_S": str(pre),
              "DURATION_S": str(duration), "RATE_PPS": rate, "SPORTS": SP, **({"TARGET_PORT": port} if port else {}), **extra}
    # compose names: <PREFIX>_ATTACK_<NAME>, except ATTACK_DURATION_S and ATTACK_SPORTS / SWEEP which keep one ATTACK_
    names = {"DURATION_S": "ATTACK_DURATION_S", "SPORTS": "ATTACK_SPORTS"}
    env.update({f"{prefix}_{names.get(k, 'ATTACK_' + k)}": v for k, v in attack.items()})
    short = host.rsplit("-", 1)[0]
    env["ATTACK_SEED"] = str(seed)  # manifest generator_config, read by the scorer
    sid = f"d_{'ctl_' if role == 'control' else ''}{family}_{short}{tag}_s{seed}_d"
    window = {"start_offset_s": pre, "end_offset_s": pre + duration, "attacker_ip": ip, "target_ip": target,
              "label": family, "attacker_port_range": SPORTS}
    sc.update(scenario_id=sid, attack_family=family, env=env, label_windows=[window],
              devices=[d for d in sc["devices"] if d["device_id"] != "attacker-01"],
              condition="D", capture_set=f"D{seed}", pair={"role": role, "device_id": host, "family": family},
              attacker_identity={"device_id": host, "ip": ip,
                                 "mqtt_client_id": extra.get("CLIENT_ID", host), "mac": "docker-assigned"},
              network_config={"iot_lan": "10.10.1.0/24", "upstream": "10.10.2.0/24", "gateway": ["10.10.1.254", "10.10.2.254"],
                              "broker": "10.10.2.10", "netem_delay_ms": 0, "netem_jitter_ms": 0},
              compose_override="same-device",
              description=f"Condition D {role} pair: {host} runs {family} while its workload goes on, seed {seed}. "
                          f"Run with --duration {pre + duration + 60 + 10}.")
    return sid, sc


def write(sid, sc):
    (ROOT / "testbed/scenarios" / f"{sid}.json").write_bytes((json.dumps(sc, indent=2) + "\n").encode())
    print(sid, re.search(r"--duration (\d+)", sc["description"]).group(1))


if __name__ == "__main__":
    for seed in SEEDS:
        for pair in PAIRS:
            write(*same_device(*pair, seed))
    # m3_same_device_addendum_timing.md (c9ab528): in D19 only, the two temp-sensor attacks that held no session start begin at 80 s
    for i in (2, 5):
        write(*same_device(*PAIRS[i], 19, pre=80, tag="_late"))
    for i in (6, 4):  # smoke: topic abuse (client id, ports) and the sensor's sweep (event names, labels)
        sid, sc = same_device(*PAIRS[i], 19)
        write(f"smoke_{sid}", {**sc, "scenario_id": f"smoke_{sid}", "smoke": True})
