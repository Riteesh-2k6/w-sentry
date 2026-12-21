"""Write the port-variation scenarios (E-PORT-*, ADR-009, approved decision 4).

    python testbed/orchestration/make_port_variation.py      # writes testbed/scenarios/pv_*.json

Only ports change between runs. Per seed s in SEEDS, one bounded SYN flood (flood_tcp, 50 pps,
20 s, attacker benign phase before and after) per target port in PORTS, all against the broker
host 10.10.2.10. s drives the attacker (ATTACK_SEED=s) and every benign device (seed 10*s+k);
the model seed is s too. Port sets: A (training) {1883, 8080, 502}, B (held out, never in
training) {9999, 50000}. Only 1883 is open on the broker host (SYN-ACK then the attacker
kernel's RST); every other target is closed (the broker's RST), so the target's response is a
property of the port and is part of what is measured.

Benign-port control: in every other run (global index odd) the benign services move to
alternate ports: the broker opens an extra anonymous listener 18830 (1883 stays open) and the
MQTT clients, including the attacker's benign phase, use it; Modbus 502 -> 1502, CoAP 5683 -> 15683.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEEDS = [7, 11, 13]
PORTS = {1883: "A", 8080: "A", 502: "A", 9999: "B", 50000: "B"}
ALT = {"BROKER_PORT": "18830", "MQTT_ALT_PORT": "18830", "MODBUS_PORT": "1502", "COAP_PORT": "15683"}


def scenario(seed, port, alt):
    base = json.loads((ROOT / "testbed/scenarios/attack_syn_flood.json").read_text())
    env = {k: str(10 * seed + i) for i, k in enumerate(["SENSOR_SEED", "PLUG_SEED", "PLC_SEED", "POLLER_SEED",
                                                         "COAP_SEED", "COAP_CLIENT_SEED"], start=1)}
    env.update({"ATTACK_FAMILY": "flood_tcp", "ATTACK_TARGET_IP": "10.10.2.10", "ATTACK_TARGET_PORT": str(port),
                "ATTACK_START_OFFSET_S": "20", "ATTACK_DURATION_S": "20", "ATTACK_RATE_PPS": "50",
                "ATTACK_MAX_PPS": "200", "ATTACK_SEED": str(seed), "ATTACK_BENIGN_PHASE": "1",
                "ATTACK_BENIGN_AFTER_S": "20"})
    if alt:
        env.update(ALT)
    sid = f"pv_flood_s{seed}_p{port}"
    return sid, {
        "scenario_id": sid,
        "description": (f"Port variation (E-PORT-*): flood_tcp at 50 pps for 20 s from attacker-01 (benign MQTT phase "
                        f"before/after) against 10.10.2.10:{port} (port set {PORTS[port]}, "
                        f"{'open' if port == 1883 else 'closed'} on the target); seed {seed}; benign services on "
                        f"{'alternate ports (MQTT 18830, Modbus 1502, CoAP 15683)' if alt else 'standard ports'}."),
        "attack_family": "flood_tcp", "label_default": "benign",
        "capture_location": base["capture_location"], "devices": base["devices"], "env": env,
        "port_variation": {"seed": seed, "attack_port": port, "port_set": PORTS[port], "target_port_open": port == 1883,
                           "benign_ports": "alternate" if alt else "standard"},
        "label_windows": [{"start_offset_s": 20, "end_offset_s": 40, "attacker_ip": "10.10.1.66",
                           "target_ip": "10.10.2.10", "label": "flood_tcp"}],
    }


if __name__ == "__main__":
    i = 0
    for seed in SEEDS:
        for port in PORTS:
            sid, sc = scenario(seed, port, alt=i % 2 == 1)
            (ROOT / "testbed/scenarios" / f"{sid}.json").write_bytes((json.dumps(sc, indent=2) + "\n").encode())
            print(sid, sc["port_variation"])
            i += 1
