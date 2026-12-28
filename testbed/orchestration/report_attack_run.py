"""Validate one phase-3 attack run and write the numbers its registry row quotes.

    python testbed/orchestration/report_attack_run.py dataset/manifests/<exp>.json --out experiments/results/E-WS1-v3b

Runs validate_benign_run (which also does the label join), drops the checks that cannot hold on an attack
run, and adds the label-integrity numbers: attack flows and packets against the attacker's own log, benign
flows of the attacker identity and of the attack IP pair, port 1884 by label, and whether every broker denial
falls inside the attack window. Numbers come only from the run's files. Exit status 1 if a check fails.
"""
import csv
import datetime as dt
import json
import re
import socket
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_benign_run as V  # noqa: E402
import flowmeter  # noqa: E402  (V puts feature-extractor/python on sys.path)
import arpfacts  # noqa: E402
import label_join  # noqa: E402
from label_join import ATTACK_BEGIN  # noqa: E402
import timebins  # noqa: E402

NOT_APPLICABLE = {"no_label_windows", "only_benign_flows"}
ABUSE = ("mqtt_auth_abuse", "mqtt_topic_abuse")


def denials(log, begin, end):
    """Broker refusals inside and outside [begin, end], from docker's own line timestamps; 1 s of slack."""
    n = Counter()
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if re.search(r"Denied \w+ from|not authori[sz]ed", line):
            m = re.search(r"\d{4}-\d\d-\d\dT[\d:]+\.\d{1,6}", line)
            ts = dt.datetime.fromisoformat(m.group(0)).replace(tzinfo=dt.timezone.utc).timestamp()
            n["inside" if begin - 1 <= ts <= end + 1 else "outside"] += 1
    return {k: n[k] for k in ("inside", "outside")}


FLOODS = {"flood_tcp": (6, lambda l4: l4[13] == 0x02), "flood_udp": (17, lambda l4: True), "flood_icmp": (1, lambda l4: l4[0] == 8)}
RATE_TOLERANCE = 0.05


def wire_packets(pcap, src, dst, family, ports=None):
    """Flood packets src -> dst in the gateway capture (SYN only / UDP / echo request) and the source MACs of src.
    ports: the window's attacker_port_range; the attacker's benign sessions to the same broker also send SYNs."""
    proto, mine = FLOODS.get(family, (None, None))
    n, macs, a, b = 0, set(), socket.inet_aton(src), socket.inet_aton(dst.split("/")[0])
    for _, _, d, _ in flowmeter.read_pcap(pcap):
        if d[12:14] == b"\x08\x00" and d[26:30] == a:
            macs.add(d[6:12].hex(":"))
            l4 = d[14 + (d[14] & 15) * 4:]
            if d[30:34] == b and d[23] == proto and mine(l4) and (not ports or proto == 1 or ports[0] <= int.from_bytes(l4[:2], "big") <= ports[1]):
                n += 1
    return n, sorted(macs)


def flood_rates(events, window_s):
    """Requested against achieved rate from the attacker's own log (older logs carry only sent)."""
    begin = next(e for e in events if e["event"] == "flood_begin")
    end = next(e for e in events if e["event"] == "flood_end")
    requested = begin["rate_pps"]
    achieved = end.get("achieved_pps", end["sent"] / window_s)
    return {"requested_pps": requested, "achieved_pps": round(achieved, 3), "requested": round(requested * begin["duration_s"]),
            "sent": end["sent"], "within_5pct": abs(achieved / requested - 1) <= RATE_TOLERANCE}




def host_workload(pcap, rows, host, window, events, first_ts):
    """Condition D: the attacking device keeps working. Its benign flows that start inside the window, its benign
    packets/s before and during the attack, attack-labelled ARP/ICMP flows it did not initiate (benign traffic the
    pair-and-time rule cannot separate), and whether the window is the attack process's own begin and end."""
    s, e = window["start_ts"], window["end_ts"]
    benign = {int(r["flow_id"]) for r in rows if r["label"] == "benign" and r["ip_a"] == host}
    pk = [p[0] for p in timebins.packets(pcap) if p[1] in benign]
    other = [r for r in rows if r["label"] == "attack" and r["proto"] in ("1", "2054") and r["ip_a"] != host]
    begin = [ev["ts"] for ev in events if ev["event"] in ATTACK_BEGIN]
    end = [ev["ts"] for ev in events if ev["event"] in [n.replace("_begin", "_end") for n in ATTACK_BEGIN]]
    return {"benign_flows_starting_in_window": sum(s <= float(r["start_ts"]) <= e for r in rows if int(r["flow_id"]) in benign),
            "benign_pps_before": round(sum(t < s for t in pk) / (s - first_ts), 2),
            "benign_pps_during": round(sum(s <= t <= e for t in pk) / (e - s), 2),
            "attack_labelled_arp_icmp_flows_not_from_host": len(other),
            "their_packets": sum(int(r["fwd_pkts"]) + int(r["bwd_pkts"]) for r in other),
            "window_is_attack_events": bool(begin and end) and abs(begin[0] - s) < 1e-3 and abs(end[-1] - e) < 1e-3}


def log_matches(family, sent, tcp_flows, end):
    """The attacker's log against what the capture holds: packets per protocol number (absent = 0) or TCP flows."""
    return {
        "flood_udp": lambda: sent.get("17", 0) == end["sent"],
        "flood_tcp": lambda: tcp_flows == end["sent"],  # one SYN source port per flow
        "scan_port": lambda: tcp_flows == end["tried"],
        "flood_icmp": lambda: sent.get("1", 0) == end["sent"],  # echo requests the attacker sent
        "scan_host": lambda: sent.get("1", 0) == end["icmp_probes"] and sent.get("2054", 0) >= end["arp_probes"],  # the sweep pairs also carry the attacker's own ARP
        "mqtt_auth_abuse": lambda: tcp_flows == end["tried"] == end["refused"],
        "mqtt_topic_abuse": lambda: tcp_flows == end["rounds"],
        "login_bruteforce": lambda: tcp_flows == end["connections"] and end["guesses"] == end["refused"] > 0 and not end["failed"],
    }[family]()


def arp_checks(packets, events, man):
    """arp_spoof labels no flow, so the log is held against the capture by MAC. The effect is read from the victims' IP
    packets, by the mode the attacker logged:
      relay  (forged_mac is the attacker's own): each victim is redirected through the attacker's MAC during the attack,
             more than it is heard directly, and (two-way) the gateway's return traffic is redirected too;
      cut    (relay off): each victim falls silent during the attack (no traffic of its own);
      framed (another device's MAC is claimed): nothing is redirected to the attacker, so the forged ARP naming that
             device is the only proof. Old logs without the mode fields read as a one-way relay attack.
    Every mode also checks that the addresses were repaired and that the attacking host kept doing its own work."""
    ev = {e["event"]: e for e in events if e["event"].startswith("arp")}
    begin, end, repair = (ev.get(k) for k in ("arpspoof_begin", "arpspoof_end", "arp_repair_sent"))
    if not (begin and end and repair):
        return {}, {"arp_attack_ran_and_repaired": False}
    macs, own, claimed = man.get("macs") or {}, begin["own_mac"], begin["claimed_ip"]
    victim, everyone = begin["victim_ip"], begin["victim_ip"] == "broadcast"
    forged_mac, two_way = begin.get("forged_mac", own), begin.get("two_way", False)
    mode = "framed" if forged_mac != own else "cut" if not begin.get("relay", True) else "relay"
    attacker_ip = next((ip for ip, m in macs.items() if m == own), None)
    lan = {d["ip"] for d in man["devices"] if d["ip"].rsplit(".", 1)[0] == claimed.rsplit(".", 1)[0] and macs.get(d["ip"]) not in (own, None)}
    victims = (lan - {claimed}) if everyone else {victim}

    def rows(lo, hi):
        for ts, _, d, _ in packets:
            if lo <= ts <= hi and d[12:14] == b"\x08\x00" and len(d) >= 34:
                yield socket.inet_ntoa(d[26:30]), socket.inet_ntoa(d[30:34]), d[6:12].hex(":"), d[0:6].hex(":")

    def redirected(lo, hi):   # a victim's IP seen from the attacker's own MAC: it is forwarding under its own identity
        return Counter(s for s, _, m, _ in rows(lo, hi) if m == own and macs.get(s, own) != own)

    def direct(lo, hi):
        return Counter(s for s, _, m, _ in rows(lo, hi) if m == macs.get(s))

    through, direct_during = redirected(begin["ts"], end["ts"]), direct(begin["ts"], end["ts"])
    after, back = sum(redirected(repair["ts"], float("inf")).values()), set(direct(repair["ts"], float("inf")))
    gw_back = sum(1 for s, dip, m, dm in rows(begin["ts"], end["ts"]) if two_way and dm == own and dip == victim and m == macs.get(claimed))
    attacker_work = sum(1 for s, _, m, _ in rows(begin["ts"], end["ts"]) if m == own and s == attacker_ip)
    want_ip = victim if two_way else claimed      # the forged ARP the gateway can see claims the victim (two-way) or the gateway
    forged_captured = sum(1 for ts, ip, mac, _ in arpfacts.claims(packets) if begin["ts"] <= ts <= end["ts"] and mac == forged_mac and ip == want_ip)
    visible = end.get("visible", end["frames"] if everyone or two_way else 0)

    if mode == "relay":
        effect = set(through) == victims and all(through[v] > direct_during.get(v, 0) for v in victims) and (gw_back > 0 if two_way else True)
    elif mode == "cut":
        effect = all(v not in through and direct_during.get(v, 0) == 0 for v in victims)
    else:  # framed: the traffic goes to the framed device, not to us; the captured forged ARP naming it is the proof
        effect = forged_captured > 0
    info = {"mode": mode, "forged_sent": end["frames"], "forged_captured": forged_captured, "visible_expected": visible,
            "victim": victim, "victims_redirected": dict(sorted(through.items())),
            "victims_direct_during": {v: direct_during.get(v, 0) for v in sorted(victims)},
            "gateway_return_redirected": gw_back, "redirected_after_repair": after, "attacker_benign_packets_during": attacker_work}
    checks = {"arp_attack_ran_and_repaired": after == 0 and victims <= back,
              "mac_list_complete": all(d["ip"] in macs for d in man["devices"]),
              "attack_took_effect_on_its_victims_only": effect,
              "attacker_log_matches_attack_traffic": forged_captured == visible}
    if "two_way" in begin:          # only new-format logs; the first trials ran attacker-01, which does stop during the attack
        checks["attacking_host_keeps_working"] = attacker_work > 0
    return info, checks


def window_inside_capture(man):
    cap = man["capture"]
    return all(cap["first_packet_ts"] <= w["start_ts"] and w["end_ts"] <= cap["last_packet_ts"] for w in man["label_windows"])


def one_run_per_log(events):
    """False if an attack begin event occurs twice: the log then holds more than one run."""
    begins = [e["event"] for e in events if e["event"].endswith("_begin") and not e["event"].startswith(("reconnect_", "idle_"))]
    return len(begins) == len(set(begins))


def victim_log(events, w):
    """login_bruteforce as the login service saw it: its answers to the attack's ports, and the right logins of the same host's user."""
    lo, hi = w["attacker_port_range"]
    n = Counter((e["event"], lo <= e.get("port", 0) <= hi) for e in events if e.get("peer") == w["attacker_ip"])
    return {"refused": n["login_refused", True], "accepted": n["login_ok", True], "user_logins": n["login_ok", False]}


def user_logins(events, w):
    """Completed benign logins of the attacking host by (who, mistakes), and how many overlap the attack."""
    done, during, start = Counter(), 0, None
    for e in events:
        if e["event"] == "login_start":
            start = e["ts"]
        elif e["event"] == "login_stop":
            done[f"{e.get('who', 'person')}_{e['mistakes']}"] += 1   # the first two smoke runs had no script
            during += start <= w["end_ts"] and e["ts"] >= w["start_ts"]
    return {"completed": dict(sorted(done.items())), "during_attack": during}


def login_checks(seen, user, guesses, pps_before, pps_during):
    """seen: victim_log; user: user_logins; the rates are the attacking host's benign packets per second."""
    return {"victim_refused_every_guess": (seen["refused"], seen["accepted"]) == (guesses, 0),
            "user_logged_in_on_the_same_pair": 0 <= seen["user_logins"] - sum(user["completed"].values()) <= 1,  # the recorder may cut the last one
            "every_kind_of_login": set(user["completed"]) == {"person_0", "person_1", "person_2", "person_3", "script_0"},
            "user_logged_in_during_attack": user["during_attack"] > 0,
            "host_keeps_working": pps_during > 0.5 * pps_before}


def report(manifest_path):
    rep = V.validate(manifest_path)
    man = json.loads(Path(manifest_path).read_text())
    w = man["label_windows"][0]
    atk, family = w["attacker_ip"], w["label"]
    raw = ROOT / "dataset/raw" / man["exp_id"] / "logs"
    rows = list(csv.DictReader((ROOT / man["processed"]).with_name("flows_labelled.csv").open(newline="")))
    att = [r for r in rows if r["label"] == "attack"]
    mine = [r for r in rows if atk in (r["ip_a"], r["ip_b"])]
    dev = next(d["device_id"] for d in man["devices"] if d["ip"] == atk)
    evs, _, _ = V.events(raw / f"{dev}.log")
    ends = [e for e in evs if e["event"].endswith("_end") and not e["event"].startswith(("reconnect_", "idle_"))]
    side = lambda r: r["port_b"] if r["ip_a"] == atk else r["port_a"]
    pkts = lambda rs: sum(int(r["fwd_pkts"]) if r["ip_a"] == atk else int(r["bwd_pkts"]) for r in rs)
    proto = lambda p: [r for r in att if r["proto"] == str(p)]
    broker_ip = next((d["ip"] for d in man["devices"] if d["role"] == "mqtt_broker"), "10.10.2.10")
    broker_pair = [r for r in mine if broker_ip in (r["ip_a"], r["ip_b"])]
    refused = denials(raw / "broker.log", w["start_ts"], w["end_ts"])
    by = lambda rs: {k: sum(r["label"] == k for r in rs) for k in ("attack", "benign")}
    rep["attack"] = {
        "family": family, "window_source": w["source"], "window_s": round(w["end_ts"] - w["start_ts"], 2),
        "window_start_after_first_packet_s": round(w["start_ts"] - man["capture"]["first_packet_ts"], 2),
        "attacker_port_range": w.get("attacker_port_range"),
        "attacker_log_end": {k: v for k, v in (ends[-1] if ends else {}).items() if k not in ("ts", "device_id")},
        "attack_flows_by_proto": dict(Counter(r["proto"] for r in att)),
        "attack_packets_sent_by_attacker_by_proto": {p: pkts(proto(p)) for p in sorted({r["proto"] for r in att})},
        "attacker_identity_flows": by(mine), "attacker_broker_pair_flows": by(broker_pair),
        "attacker_flows_to_port_1884": by([r for r in mine if side(r) == "1884"]),
        "benign_sessions_by_kind": dict(Counter(e["kind"] for e in evs if e["event"] == "benign_session")),
        "broker_refusals_vs_window": refused}
    end = rep["attack"]["attacker_log_end"]
    sent = rep["attack"]["attack_packets_sent_by_attacker_by_proto"]
    rep["checks"] = {k: v for k, v in rep["checks"].items() if k not in NOT_APPLICABLE}
    if family in ABUSE:  # refusals are the attack here: they must exist, and only inside the window
        del rep["checks"]["zero_broker_denials"]
        rep["checks"]["broker_refusals_only_in_window"] = refused["inside"] > 0 and refused["outside"] == 0
    if family == "arp_spoof":
        rep["attack"]["arp"], checks = arp_checks(list(flowmeter.read_pcap(ROOT / man["pcap"]["path"])), evs, man)
        rep["checks"].update(checks)
    else:
        rep["checks"]["attacker_log_matches_attack_traffic"] = log_matches(family, sent, len(proto(6)), end)
    if family == "login_bruteforce":
        victim = next(d["device_id"] for d in man["devices"] if d["ip"] == w["target_ip"])
        seen, user = victim_log(V.events(raw / f"{victim}.log")[0], w), user_logins(evs, w)
        rep["attack"].update(victim_log=seen, user_logins=user)
    captured, macs = wire_packets(ROOT / man["pcap"]["path"], atk, w["target_ip"], family, w.get("attacker_port_range"))
    rep["attack"]["attacker_macs_on_wire"] = macs
    if family in FLOODS:
        rates = flood_rates(evs, w["end_ts"] - w["start_ts"])
        rep["attack"]["flood"] = {**rates, "captured_at_gateway": captured,
                                  "kernel_drops": rep["info"]["capture"]["tcpdump_dropped_by_kernel"]}
        rep["checks"]["achieved_rate_within_5pct"] = rates["within_5pct"]
        rep["checks"]["sent_equals_captured"] = rates["sent"] == captured
    if man.get("condition") == "D" or man.get("pair", {}).get("role") == "unseen" or family == "login_bruteforce":
        h = host_workload(ROOT / man["pcap"]["path"], rows, atk, w, evs, man["capture"]["first_packet_ts"])
        rep["attack"]["host_workload"] = h
        if family == "login_bruteforce":
            rep["checks"].update(login_checks(seen, user, end["guesses"], h["benign_pps_before"], h["benign_pps_during"]))
        if man.get("condition") == "D":  # a quiet unseen device keeps one session open: no flow need start in 20 s
            rep["checks"]["host_benign_flow_starts_in_window"] = h["benign_flows_starting_in_window"] > 0
        rep["checks"]["window_is_attack_events"] = h["window_is_attack_events"]
    rep["checks"]["window_inside_capture"] = window_inside_capture(man)
    rep["checks"]["one_run_per_log"] = one_run_per_log(evs)
    rep["pass"] = all(rep["checks"].values())
    return rep


if __name__ == "__main__":
    rep = report(sys.argv[1])
    if "--out" in sys.argv:
        out = Path(sys.argv[sys.argv.index("--out") + 1])
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{rep['exp_id']}.json").write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({"exp_id": rep["exp_id"], "pass": rep["pass"], "failed": [k for k, v in rep["checks"].items() if not v],
                      "labels": rep["info"]["labels"], "device_failures": {k: v for k, v in rep["info"]["device_failures"].items() if v},
                      "attack": rep["attack"]}, indent=1))
    sys.exit(0 if rep["pass"] else 1)
