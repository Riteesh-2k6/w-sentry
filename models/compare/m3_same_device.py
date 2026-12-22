"""Condition D: attacks from devices that keep working (E-M3-CMP-4). Protocol: experiments/configs/m3_same_device_protocol.md, with m3_testbed_addendum.md.

python -m models.compare.m3_same_device preflight [EXP_ID ...]   every check, no model
python -m models.compare.m3_same_device score                     once, both sets, after `m3 campaign`, into experiments/results/E-M3-CMP-4/
"""
import argparse
import json

import numpy as np
import pandas as pd

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import logreg, m3
from models.tcn.m3_verdicts import ms

import timebins  # noqa: E402  (models.common.data puts feature-extractor/python on the path)

SETS = REPO_ROOT / "experiments/configs/m3_same_device_sets.json"
REGISTERED = "2026-12-22T15:51:53+00:00"  # commit 204ed2f
NEW = {"flood_tcp": "plc-poller-01", "flood_udp": "smart-plug-01", "flood_icmp": "temp-sensor-01", "scan_port": "smart-plug-01", "scan_host": "temp-sensor-01",
       "mqtt_auth_abuse": "temp-sensor-01", "mqtt_topic_abuse": "smart-plug-01"}
CONTROL = {"flood_tcp": "smart-plug-01", "scan_port": "plc-poller-01"}
HOSTS = sorted(set(NEW.values()))
# (family, host): (target device, TCP ports or None where the protocol table names none); every other pair targets the broker
TARGETS = {("flood_tcp", "plc-poller-01"): ("plc-01", range(502, 503)), ("scan_port", "plc-poller-01"): ("plc-01", range(400, 600)),
           ("mqtt_auth_abuse", "temp-sensor-01"): ("broker", range(1884, 1885)), ("mqtt_topic_abuse", "smart-plug-01"): ("broker", range(1883, 1884))}
SWEEP = "10.10.1.0/24"
ADDED = ("logreg_flow", "logreg_bin2s")  # m3_same_device_addendum_logreg.md: reported, no verdict
# id: (role, head, metric, bound, sign, only this host)
HYPOTHESES = {"HD1": ("primary", "binary", "macro_f1_present", 0.85, 1, None), "HD2": ("primary", "binary", "fpr_benign", 0.02, -1, None),
              "HD3": ("secondary", "multiclass", "macro_f1_present", 0.60, 1, None), "HD4": ("secondary", "binary", "fpr_benign", 0.05, -1, "temp-sensor-01")}
JUST_AFTER = int(16 / m3.UNIT_S)  # units that start within 16 s after the attack


def host_of(m):
    return next(d["device_id"] for d in m["devices"] if d["ip"] == m["label_windows"][0]["attacker_ip"])


def check_manifest(name, m, pairs=None):
    """One capture of D19 or D23: a phase-3 device attacks from its own address in the phase-3 network, no attacker container."""
    ip, base = m3.check_common(name, m), m3.base_devices()
    if m["attack_family"] == "none":
        m3.refuse(m, name, "condition D has no benign capture")
    if ip != base:
        m3.refuse(m, name, f"the inventory is not phase 3 without the attacker: {sorted(set(ip.items()) ^ set(base.items()))}")
    if str(m["generator_config"].get("SENSOR_SEED")) != f"{name[1:]}1":
        m3.refuse(m, name, f"device seed {m['generator_config'].get('SENSOR_SEED')}, expected {name[1:]}1")
    if len(m3.attackers_of(m)) != 1:
        m3.refuse(m, name, f"it names several attackers: {m3.attackers_of(m)}")
    lo, hi = m["label_windows"][0].get("attacker_port_range") or (0, 0)  # m3_testbed_addendum.md, point 3: in every D window
    if not 1024 <= lo <= hi <= 32767:
        m3.refuse(m, name, f"attacker_port_range {lo}-{hi}, expected inside 1024-32767")
    host = host_of(m)
    if (pairs or {}).get(m["attack_family"], host) != host or host not in (NEW[m["attack_family"]], CONTROL.get(m["attack_family"])):
        m3.refuse(m, name, f"{m['attack_family']} from {host} is not the registered pair")
    target = {t.removesuffix("/32") for t in str(m["label_windows"][0].get("target_ip")).split(",")}
    want = {base[TARGETS.get((m["attack_family"], host), ("broker", None))[0]]} | ({SWEEP} if m["attack_family"] == "scan_host" else set())
    if target != want:
        m3.refuse(m, name, f"{m['attack_family']} from {host} targets {sorted(target)}, the protocol says {sorted(want)}")


def check_sets(sets):
    if set(sets) != {"D19", "D23"}:
        raise ValueError(f"need D19 and D23, got {sorted(sets)}")
    m3.no_repeats(e for v in sets.values() for e in v["new"] + v["control"])
    for name, v in sets.items():
        for part, pairs in (("new", NEW), ("control", CONTROL)):
            ms_ = [D.load_manifest(e) for e in v[part]]
            if sorted(m["attack_family"] for m in ms_) != sorted(pairs):
                raise ValueError(f"{name}/{part}: need one capture per family of {sorted(pairs)}")
            for m in ms_:
                check_manifest(name, m, pairs)


def workload(exp_id):
    """The host's own traffic: benign flows it starts inside the attack window (0 fails the capture) and packets/s of its benign flows before and during, counted
    packet by packet, because most sessions cross an edge of the window. Also refuses attack flows to other TCP ports than the protocol table names."""
    m = D.load_manifest(exp_id)
    w, f = m["label_windows"][0], pd.read_csv(REPO_ROOT / "dataset/processed" / exp_id / "flows_labelled.csv")
    ports = TARGETS.get((m["attack_family"], host_of(m)), (None, None))[1]
    hit = f[(f.label == "attack") & (f.ip_a == w["attacker_ip"]) & (f.proto == 6)]
    if ports and (not len(hit) or not set(hit.port_b) <= set(ports)):
        raise ValueError(f"{exp_id}: attack flows to TCP ports {sorted(set(hit.port_b))[:5]}, the protocol says {ports.start}-{ports.stop - 1}")
    f = f[(f.device_id == host_of(m)) & (f.label == "benign")]
    inside = f[(f.start_ts >= w["start_ts"]) & (f.start_ts <= w["end_ts"])]
    if not len(inside):
        raise ValueError(f"{exp_id}: {host_of(m)} starts no benign flow during its attack, so the workload did not go on")
    own, first = set(f.flow_id), m["capture"]["first_packet_ts"]
    ts = np.array([p[0] for p in timebins.packets(REPO_ROOT / m["pcap"]["path"], m.get("extraction", {}).get("flow_timeout_s", 120.0)) if p[1] in own])
    rate = lambda lo, hi: float(((ts >= lo) & (ts <= hi)).sum() / (hi - lo))
    return {"host": host_of(m), "benign_flows_started_in_window": len(inside), "benign_pps_before": rate(first, w["start_ts"]),
            "benign_pps_in_window": rate(w["start_ts"], w["end_ts"])}


def preflight(cfg, exp_ids):
    rec = m3.preflight(cfg, exp_ids, REGISTERED)
    return {e: {**r, "workload": workload(e)} for e, r in rec.items()}


def phase(u):
    """Where a benign host unit lies relative to the attack of its capture: before, just_after (it starts within 16 s after the attack), later.
    The last attack unit holds the end of the attack, so these are the 8 units after it."""
    out = np.array(["" for _ in range(len(u))], dtype=object)
    for (e, d), i in u.groupby(["exp_id", "device_id"]).indices.items():
        k, a = u.k.values[i], u.k.values[i][u.family.values[i] != D.BENIGN]
        if len(a):
            out[i] = np.where(k < a.min(), "before", np.where(k <= a.max() + JUST_AFTER, "just_after", "later"))
    return out


def score_condition(cfg, frozen, common_of, new, control, rule="max"):
    """All registered numbers of one set. Host units: the attacking device in its own capture."""
    res, u, pred, common, truth = m3.score_set(cfg, frozen, new + control, rule, common_of)
    host = {e: host_of(D.load_manifest(e)) for e in new + control}
    is_host, is_new = (u.device_id == u.exp_id.map(host)).values, u.exp_id.isin(new).values
    labels, where, ben = next(iter(frozen.values())).labels, phase(u), (u.family == D.BENIGN).values
    masks = {"host_new": is_host & is_new, "host_new_common": is_host & is_new & common, "host_control": is_host & ~is_new, "other_devices_new": ~is_host & is_new,
             **{f"host_new_{h}": is_host & is_new & (u.device_id == h).values for h in HOSTS}}
    out = {"units": {k: {f: int(n) for f, n in u.family[v].value_counts().sort_index().items()} for k, v in masks.items()}, "coverage": res["coverage"], "metrics": {}, "recall_by_pair": {},
           "false_positives_by_phase": {}, "benign_units_by_phase": {p: int((masks["host_new"] & ben & (where == p)).sum()) for p in ("before", "just_after", "later")}}
    for (m, t, s), p in pred.items():
        for k, v in masks.items():
            out["metrics"].setdefault(k, {}).setdefault(t, {}).setdefault(m, {})[f"s{s}"] = m3.scores(truth[t][v], p[v], m3.names(labels, t))
        out["false_positives_by_phase"].setdefault(t, {}).setdefault(m, {})[f"s{s}"] = {
            x: int((masks["host_new"] & ben & (where == x) & (p > 0)).sum()) for x in ("before", "just_after", "later")}
        for e in new + control:
            v = is_host & ~ben & (u.exp_id == e).values
            key = f"{D.load_manifest(e)['attack_family']} from {host[e]}" + ("" if e in new else " (control)")
            r = out["recall_by_pair"].setdefault(key, {"n": int(v.sum())}).setdefault(t, {}).setdefault(m, {"detected": [], "named": []})
            r["detected"].append(float((p[v] > 0).mean()))
            r["named"].append(float((p[v] == truth[t][v]).mean()))
    return out, u, pred


def verdicts(results):
    out = {}
    for h, (role, task, key, bound, sign, only) in HYPOTHESES.items():
        per = {n: [x[key] for x in r["metrics"][f"host_new_{only}" if only else "host_new"][task]["tcn_2s"].values()] for n, r in sorted(results.items())}
        ok = lambda x: m3.meets(x, bound, sign)
        out[h] = {"role": role, "metric": f"{task}/{key}" + (f"/{only}" if only else ""), "bound": f"{'>=' if sign > 0 else '<='} {bound}", "seed_values": per,
                  "set_values": {n: float(np.mean(v)) for n, v in per.items()}, "verdict": m3.condition_verdict([np.mean(v) for v in per.values()], ok),
                  "capture_set_abs_difference": {"n": 2, "value": float(abs(np.subtract(*[np.mean(v) for v in per.values()])))},
                  "training_seed_std": {"n": 3, **{k: ms(v)["std"] for k, v in per.items()}}, "at_ceiling": sign > 0 and min(min(v) for v in per.values()) >= 0.999,
                  "seeds_on_the_wrong_side": {n: [i for i, x in enumerate(v) if not ok(x)] for n, v in per.items()}}
    out["condition_D"] = "passed" if all(out[h]["verdict"] == "supported in both sets" for h in ("HD1", "HD2")) else "not passed"
    return out


def host_fpr_in_a():
    """The same three devices in A19 and A23, where they do not attack: from the registered campaign's decisions."""
    out = {}
    for n in ("A19", "A23"):
        f = m3.RESULTS / "E-M3-CMP-2" / f"units_{n}.csv.gz"
        if not f.exists():
            raise SystemExit(f"{f} is missing: run `python -m models.compare.m3 campaign` first, condition D is reported beside its result")
        u = pd.read_csv(f)
        out[n] = {h: ms([float((u[u.device_id == h][f"tcn_2s|binary|s{s}"] > 0).mean()) for s in (0, 1, 2)]) for h in HOSTS}
    return out


def score():
    out = m3.RESULTS / "E-M3-CMP-4"
    m3.refuse_second_scoring(out)
    in_a = host_fpr_in_a()
    sets = json.loads(SETS.read_text())
    check_sets(sets)
    checked = preflight(load_config(m3.CONFIG), [e for v in sets.values() for e in v["new"] + v["control"]])
    cfg, frozen, seven = logreg.nine()  # the two logistic regressions (ADDED) define no common set and get no verdict
    scored, last = {}, {}
    for n, v in sorted(sets.items()):
        scored[n] = score_condition(cfg, frozen, seven, v["new"], v["control"])
        last[n] = score_condition(cfg, frozen, seven, v["new"], v["control"], "last")
        scored[n][0]["intensity"] = m3.intensities(v["new"] + v["control"])
        m3.bins.cache_clear()
    summary = {"registered": REGISTERED, "sets": sets, "preflight": checked, "verdicts": verdicts({n: r[0] for n, r in scored.items()}), "host_fpr_in_condition_A": in_a,
               "added_later_without_verdict": ADDED}

    def write(folder):
        for n, r in scored.items():
            m3.dump_set(folder, n, *r)
            m3.dump_set(folder / "sensitivity_last_output", n, *last[n])  # metrics and every decision under the other rule; decides nothing
        m3.write_json(folder / "summary.json", summary)
    m3.publish(out, write)
    print(json.dumps(summary["verdicts"], indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["preflight", "score"])
    ap.add_argument("exp_ids", nargs="*", help="preflight only")
    a = ap.parse_args()
    if a.step == "score":
        score()
    else:
        ids = a.exp_ids
        if not ids:
            sets = json.loads(SETS.read_text())
            check_sets(sets)
            ids = [e for v in sets.values() for e in v["new"] + v["control"]]
        for e in ids:
            check_manifest(str(D.load_manifest(e).get("capture_set")), D.load_manifest(e))
        print(json.dumps(preflight(load_config(m3.CONFIG), ids), indent=1), f"\npreflight passed: {len(ids)} captures, no model loaded")
