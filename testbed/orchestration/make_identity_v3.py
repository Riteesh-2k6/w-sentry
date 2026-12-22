"""Write the phase-3 identity-control scenarios (ADR-009, docs/handover/ws1-identity-clean.md).

    python testbed/orchestration/make_identity_v3.py      # writes testbed/scenarios/*_v3*.json etc.

Every scenario shares one benign background (BACKGROUND): duty-cycled MQTT and Modbus clients that
open many short sessions, and a slow benign ARP/ICMP discovery of 10.10.1.0/26 by the smart plug.
Attacks stay bounded (50 pps nominal, 10 s, cap 200) and always hit a peer the attacking identity
also has benign sessions with. Seed 7 keeps the plain name; other seeds get a `_s<seed>` suffix.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPORTS = [1024, 32767]  # attack source ports; the containers' kernels use 32768-60999 for real sessions
PRE, ATT, POST = 60, 10, 60
BACKGROUND = {
    "SENSOR_PERIOD_S": "1.5", "SENSOR_P_RECONNECT": "0.5", "SENSOR_RECONNECT_GAP_S": "0.2-1.5",
    "PLUG_PERIOD_S": "0.6", "PLUG_P_RECONNECT": "0.9", "PLUG_RECONNECT_GAP_S": "0.1-0.5",
    "PLUG_DISCOVERY_CIDR": "10.10.1.0/26",
    "POLLER_PERIOD_S": "0.6", "POLLER_P_RECONNECT": "0.7", "POLLER_SERVE": "1",
    "COAP_CLIENT_PERIOD_S": "1.5", "COAP_CLIENT_FRESH": "1", "COAP_CLIENT_SERVE": "1",
}
ATTACKER = {"ATTACK_BENIGN_PHASE": "1", "ATTACK_BENIGN_MIX": "1", "ATTACK_BENIGN_PERIOD_S": "0.2",
            "ATTACK_START_OFFSET_S": str(PRE), "ATTACK_DURATION_S": str(ATT), "ATTACK_BENIGN_AFTER_S": str(POST),
            "ATTACK_RATE_PPS": "50", "ATTACK_MAX_PPS": "200", "ATTACK_TARGET_IP": "10.10.2.10"}
SP = f"{SPORTS[0]}-{SPORTS[1]}"
BROKER, PLC = "10.10.2.10", "10.10.1.21"

# name: (family, attacker ip, target ip, attacker container present, extra env, seeds, sentence)
SCENARIOS = {
    "benign_all_devices_v3": ("none", None, None, True, {"ATTACK_FAMILY": "none", "ATTACK_DISCOVERY_CIDR": "10.10.1.0/24"}, [7, 11, 13],
        "No attack. attacker-01 only runs its heavy benign phases and one slow benign discovery of 10.10.1.0/24, so sweep pairs are not attack-only."),
    "attack_syn_flood_v3": ("flood_tcp", "10.10.1.66", BROKER, True, {"ATTACK_FAMILY": "flood_tcp", "ATTACK_TARGET_PORT": "1883", "ATTACK_SPORTS": SP}, [7, 11, 13],
        "SYN flood from attacker-01 to the broker 10.10.2.10:1883 between two heavy benign phases."),
    "attack_port_scan_v3": ("scan_port", "10.10.1.66", BROKER, True, {"ATTACK_FAMILY": "scan_port", "ATTACK_SCAN_PORT_LO": "1700", "ATTACK_SCAN_PORT_HI": "1899", "ATTACK_SPORTS": SP}, [7],
        "TCP connect() scan of broker ports 1700-1899 (1883 and 1884 open) from attacker-01 between two heavy benign phases."),
    "attack_flood_icmp_v3": ("flood_icmp", "10.10.1.66", BROKER, True, {"ATTACK_FAMILY": "flood_icmp"}, [7],
        "ICMP echo flood (one echo id, incrementing sequence) from attacker-01 to the broker host between two heavy benign phases."),
    "attack_from_plug_to_broker": ("flood_tcp", "10.10.1.12", BROKER, False,
        {"PLUG_ATTACK_FAMILY": "flood_tcp", "PLUG_ATTACK_TARGET_IP": BROKER, "PLUG_ATTACK_TARGET_PORT": "1883", "PLUG_ATTACK_START_OFFSET_S": str(PRE),
         "PLUG_ATTACK_DURATION_S": str(ATT), "PLUG_ATTACK_RATE_PPS": "50", "PLUG_ATTACK_SPORTS": SP}, [7, 11, 13],
        "No attacker container. The smart plug SYN-floods the broker it also publishes to; its normal MQTT sessions run through the whole capture and stay benign by the window's attacker_port_range."),
    "attack_from_poller_scan": ("scan_port", "10.10.2.22", PLC, False,
        {"POLLER_ATTACK_FAMILY": "scan_port", "POLLER_ATTACK_TARGET_IP": PLC, "POLLER_ATTACK_START_OFFSET_S": str(PRE), "POLLER_ATTACK_DURATION_S": str(ATT),
         "POLLER_ATTACK_RATE_PPS": "50", "POLLER_ATTACK_SCAN_PORT_LO": "400", "POLLER_ATTACK_SCAN_PORT_HI": "599", "POLLER_ATTACK_SPORTS": SP}, [7],
        "No attacker container. The PLC poller scans PLC ports 400-599 (502 open) while it keeps polling. The target is the PLC, not the broker: poller and broker share the upstream subnet, so that traffic never crosses the capturing gateway."),
}


def scenario(name, seed):
    family, src, dst, attacker, extra, _, text = SCENARIOS[name]
    base = json.loads((ROOT / "testbed/scenarios/attack_syn_flood.json").read_text())
    env = {k: str(10 * seed + i) for i, k in enumerate(["SENSOR_SEED", "PLUG_SEED", "PLC_SEED", "POLLER_SEED", "COAP_SEED", "COAP_CLIENT_SEED"], start=1)}
    env.update(BACKGROUND)
    if attacker:
        env.update(ATTACKER, ATTACK_SEED=str(seed))
    env.update(extra)
    sid = name if seed == 7 else f"{name}_s{seed}"
    window = {"start_offset_s": PRE, "end_offset_s": PRE + ATT, "attacker_ip": src, "target_ip": dst, "label": family}
    if family in ("flood_tcp", "scan_port"):
        window["attacker_port_range"] = SPORTS
    return sid, {"scenario_id": sid, "description": f"Phase-3 identity control (ADR-009), seed {seed}. {text} Run with --duration 140.",
                 "attack_family": family, "label_default": "benign", "capture_location": base["capture_location"],
                 "devices": [d for d in base["devices"] if attacker or d["device_id"] != "attacker-01"],
                 "env": env, "label_windows": [window] if src else []}


if __name__ == "__main__":
    for name, spec in SCENARIOS.items():
        for seed in spec[5]:
            sid, sc = scenario(name, seed)
            (ROOT / "testbed/scenarios" / f"{sid}.json").write_bytes((json.dumps(sc, indent=2) + "\n").encode())
            print(sid)
