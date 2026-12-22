"""Write the independent-evaluation scenarios (docs/handover/ws1-independent.md).

    python testbed/orchestration/make_independent.py   # testbed/scenarios/*_s19_a.json ... and smoke_*.json

Each scenario is make_identity_v3's scenario at seeds 19 and 23 with exactly one factor changed per condition:
  a  nothing: same network and attacker identity as phase 3
  b  attacker identity: IP .77, fixed MAC, device id and MQTT client id attacker-02
  c  network: both subnets, gateway and broker host, and 10 +- 2 ms netem egress delay on both gateway interfaces
The three floods request the rates the training seeds 7/11/13 ACHIEVED (UDP 25, ICMP 22, SYN 21 packets/s),
not the nominal 100/50/50 they asked for: the old sender added about 27 ms of send() time to every period, so
the model's training data holds those intensities. The fixed sender now delivers what is asked, so asking for
the nominal rates would change the attack intensity by 2 to 4 times.
"""
import json
import re

from make_identity_v3 import ROOT, SCENARIOS, scenario

SEEDS = (19, 23)
NAMES = ["benign_all_devices_v3", "attack_syn_flood_v3", "attack_flood_udp_v3", "attack_flood_icmp_v3",
         "attack_port_scan_v3", "attack_scan_host_v3", "attack_mqtt_auth_abuse_v3", "attack_mqtt_topic_abuse_v3"]
RATES = {"flood_tcp": "21", "flood_udp": "25", "flood_icmp": "22"}
NET = {"lan": "10.10.1", "up": "10.10.2", "gw": "254", "broker": "10", "netem_delay_ms": 0, "netem_jitter_ms": 0}
WHO = {"device_id": "attacker-01", "host": "66", "mac": None}
CONDITIONS = {
    "a": (NET, WHO),
    "b": (NET, {"device_id": "attacker-02", "host": "77", "mac": "02:42:0a:0a:01:4d"}),
    "c": ({"lan": "10.20.31", "up": "10.20.47", "gw": "253", "broker": "20", "netem_delay_ms": 10, "netem_jitter_ms": 2}, WHO),
}


def independent(name, seed, cond):
    net, who = CONDITIONS[cond]
    sid, sc = scenario(name, seed)
    if sc["attack_family"] in RATES:
        sc["env"]["ATTACK_RATE_PPS"] = RATES[sc["attack_family"]]
        sc["description"] += f" Requests {RATES[sc['attack_family']]} packets/s, the rate seeds 7/11/13 achieved."
    swap = {"10.10.1.66": f"{net['lan']}.{who['host']}", "10.10.1.254": f"{net['lan']}.{net['gw']}",
            "10.10.2.10": f"{net['up']}.{net['broker']}", "10.10.1.": f"{net['lan']}.", "10.10.2.": f"{net['up']}.",
            "attacker-01": who["device_id"]}
    sc = json.loads(re.sub("|".join(map(re.escape, swap)), lambda m: swap[m.group(0)], json.dumps(sc)))  # one pass
    for d in sc["devices"]:
        if d["device_id"] == who["device_id"] and who["device_id"] != "attacker-01":
            d["service"] = "attacker-01"
    env = sc["env"]
    if net != NET:
        env.update(LAN_PREFIX=net["lan"], UP_PREFIX=net["up"], GW_HOST_ID=net["gw"], BROKER_HOST_ID=net["broker"],
                   NETEM_DELAY_MS=str(net["netem_delay_ms"]), NETEM_JITTER_MS=str(net["netem_jitter_ms"]))
    if who != WHO:
        env.update(ATTACKER_HOST_ID=who["host"], ATTACKER_ID=who["device_id"], ATTACKER_MAC=who["mac"])
    sid = f"{name}_s{seed}_{cond}"
    sc.update(scenario_id=sid, condition=cond.upper(), capture_set=f"{cond.upper()}-s{seed}",
              attacker_identity={"device_id": who["device_id"], "mqtt_client_id": who["device_id"],
                                 "ip": f"{net['lan']}.{who['host']}", "mac": who["mac"] or "docker-assigned"},
              network_config={"iot_lan": f"{net['lan']}.0/24", "upstream": f"{net['up']}.0/24",
                              "gateway": [f"{net['lan']}.{net['gw']}", f"{net['up']}.{net['gw']}"],
                              "broker": f"{net['up']}.{net['broker']}", "netem_delay_ms": net["netem_delay_ms"],
                              "netem_jitter_ms": net["netem_jitter_ms"]},
              compose_override=cond != "a")
    sc["description"] = f"Independent evaluation condition {cond.upper()}. " + sc["description"]
    return sid, sc


def write(sid, sc):
    (ROOT / "testbed/scenarios" / f"{sid}.json").write_bytes((json.dumps(sc, indent=2) + "\n").encode())
    print(sid, re.search(r"--duration (\d+)", sc["description"]).group(1))


if __name__ == "__main__":
    assert set(NAMES) <= set(SCENARIOS)
    for cond in CONDITIONS:
        for seed in SEEDS:
            for name in NAMES:
                write(*independent(name, seed, cond))
    for cond in "bc":  # smoke runs: kept out of the campaign
        sid, sc = independent("attack_flood_udp_v3", 19, cond)
        write(f"smoke_{cond}_{sid}", {**sc, "scenario_id": f"smoke_{cond}_{sid}", "smoke": True})
