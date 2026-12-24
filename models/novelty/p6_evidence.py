"""E-P6-DEV-1: evidence for the draft of the next experiment, on used captures only. No hypothesis, nothing trained. Run: python -m models.novelty.p6_evidence

1. False alarms of the frozen models and of the profile on devices that no model was trained on.
2. The same attacks made weaker: a share of the attack flows is dropped at random. A simulation, not a recording: a slower attack also changes the timing of what remains.
camera-01, thermostat-01, smart-plug-02 and smart-plug-03 are judged by the models trained on all known devices, smart-plug-01 by the models trained without it.
"""
import json
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from models.common import data as D
from models.common.config import REPO_ROOT
from models.compare import heldout as H
from models.compare import m3
from models.novelty import p4, p5
from models.novelty import profile as P

import sequences  # noqa: E402
import timebins  # noqa: E402

NEW, PLUG = ("camera-01", "smart-plug-02", "smart-plug-03", "thermostat-01"), "smart-plug-01"
MODELS, KEEP, ECHO_S = {"tcn": "tcn_2s", "forest": "rf_bin2s"}, (1.0, 0.25, 0.1), 16
PACKETS, FLOWS = timebins.packets, sequences.load_flows


def paths(device):
    if device == PLUG:
        q = p5.model_paths()
        return {"tcn": q["classifier"], "forest": q["forest"]}
    f = json.loads((REPO_ROOT / "experiments/configs/m3_frozen_models.json").read_text())
    out = {}
    for n, m in MODELS.items():
        rows = [f[f"{m}/binary/s{s}"] for s in p4.SEEDS]
        if any(m3.sha256(REPO_ROOT / r["path"]) != r["sha256"] for r in rows):
            raise ValueError(f"{m} is not the frozen model")
        out[n] = [REPO_ROOT / r["path"] for r in rows]
    return out


def weaken(keep):
    drop = set()

    def flows(*a, **k):
        rng = np.random.default_rng(1)
        rows = FLOWS(*a, **k)
        drop.clear()
        drop.update(int(r["flow_id"]) for r in rows if r["label"] == "attack" and rng.random() > keep)
        return [r for r in rows if int(r["flow_id"]) not in drop]

    sequences.load_flows, timebins.packets = (FLOWS, PACKETS) if keep == 1 else (flows, lambda *a, **k: [p for p in PACKETS(*a, **k) if p[1] not in drop])


def capture(job):
    e, keep, devices = job
    weaken(keep)
    m, rows = D.load_manifest(e), timebins.exp_bins(e, 2.0)[0]
    u = pd.DataFrame([(e, r["device_id"], r["bin_index"], r["attack_family"] if r["label"] else D.BENIGN) for r in rows], columns=["exp_id", "device_id", "k", "family"])
    m3.bins = lambda *_: (rows, None)  # m3.inputs must see the weakened capture
    ts, X, spec = np.array([r["bin_start_ts"] for r in rows], float), P.matrix(rows), H.all_models()["models"]
    stop = m["capture"].get("containers_stop_ts") or m["capture"]["first_packet_ts"] + m["requested_duration_s"]  # the Phase 4 captures have no stop time
    out = []
    for group in ([d for d in devices if d == PLUG], [d for d in devices if d != PLUG]):
        if not group:
            continue
        prob = {}
        for n, ps in paths(group[0]).items():
            for s, path in zip(p4.SEEDS, ps):
                z, d = m3.Frozen(path, "binary"), spec[MODELS[n]]
                x, unit, order = m3.inputs(d["data"], d["model"]["family"], z.scaler, [e], u)
                prob[f"{n}{s}"] = m3.decide(len(u), unit, order, z.predict(x))[:, 1] >= 0.5
        for v in group:
            ix = np.flatnonzero(u.device_id == v)
            w, j = p4.observed([rows[i] for i in ix])
            fam = u.family.values[ix]
            end = ts[ix][fam != D.BENIGN].max(initial=-np.inf)
            out.append(pd.DataFrame({"exp_id": e, "device_id": v, "keep": keep, "family": fam, "active": [float(rows[i]["fwd_pkts"]) + float(rows[i]["bwd_pkts"]) > 0 for i in ix], "holds": [int(rows[i]["attack_pkts"]) > 0 for i in ix], "scored": j & (ts[ix] + 2 <= stop), "echo": (ts[ix] > end) & (ts[ix] < end + 2 + ECHO_S),
                                     "profile0": np.nan_to_num(p4.judge_unseen(X[ix], w, j), nan=-1) > 0.5, **{k: p[ix] for k, p in prob.items()}}))
    return pd.concat(out)


def share(t, method):
    return round(float(t[[c for c in t if c[:-1] == method]].mean().mean()), 4) if len(t) else None


def main():
    ids = [e for f in ("p4_sets", "p5_sets") for v in json.loads((REPO_ROOT / f"experiments/configs/{f}.json").read_text()).values() for e in v]
    man = {e: D.load_manifest(e) for e in ids}
    host = {e: next(d["device_id"] for d in man[e]["devices"] if d["ip"] == man[e]["label_windows"][0]["attacker_ip"]) for e in ids if man[e]["label_windows"]}
    here = {e: [d["device_id"] for d in man[e]["devices"] if d["device_id"] in NEW] for e in ids}
    after = lambda e: "unseen_after" in e or "p5_" in e  # noqa: E731
    jobs = [(e, 1.0, here[e] + [PLUG] * ("p5_" in e)) for e in ids if here[e] and "unseen_inside" not in e]
    jobs += [(e, k, [host[e]]) for e in ids if e in host and after(e) and (host[e] in NEW or "p5_" in e) for k in KEEP[1:]]
    with ProcessPoolExecutor(4) as ex:
        t = pd.concat(ex.map(capture, jobs))
    methods, res = ("profile", *MODELS), {"captures": len({j[0] for j in jobs}), "false_alarms": {}, "weaker_attacks": {}, "balanced_accuracy": {}}
    ben = t[t.scored & (t.keep == 1) & (t.family == D.BENIGN)]
    for v, g in ben.groupby("device_id"):
        res["false_alarms"][v] = {"units": len(g), "captures": g.exp_id.nunique(), "active_share": round(float(g.active.mean()), 3), "active_units_echo_cut": {"units": int((g.active & ~g.echo).sum()), **{m: share(g[g.active & ~g.echo], m) for m in methods}}, **{m: share(g, m) for m in methods}, **{f"{m}_outside_16s_after_attack": share(g[~g.echo], m) for m in methods},
                                  "profile_worst_capture": round(float(g.groupby("exp_id").profile0.mean().max()), 4), "profile_alarms_per_hour": round(float(g.profile0.sum() / (len(g) * 2 / 3600)), 2)}
    att = t[t.family != D.BENIGN]
    for (v, f, k), g in att.groupby(["device_id", "family", "keep"]):
        res["weaker_attacks"][f"{v}/{f}/{k:g}"] = {"attacks": g.exp_id.nunique(), "units": len(g), **{m: share(g, m) for m in methods}, "units_with_an_attack_packet": int(g.holds.sum()), "recall_on_those": {m: share(g[g.holds], m) for m in methods}, "attacks_found_by_profile": int(g.groupby("exp_id").profile0.any().sum())}
    good = ben[ben.active & ~ben.echo]
    for k in KEEP:  # as proposed in the draft: units that hold an attack packet against active benign units, 16 s after an attack left out
        a = att[(att.keep == k) & att.holds]
        cell = {v: {m: round(float(np.mean([share(g, m) for _, g in a[a.device_id == v].groupby("family")]) / 2 + (1 - share(good[good.device_id == v], m)) / 2), 3) for m in methods} for v in sorted(set(a.device_id))}
        res["balanced_accuracy"][f"{k:g}"] = {**cell, "mean_without_smart-plug-01": {m: round(float(np.mean([c[m] for v, c in cell.items() if v != PLUG])), 3) for m in methods}}
        pairs = [share(g, "profile") for _, g in a.groupby(["device_id", "family"])]
        res["balanced_accuracy"][f"{k:g}"]["profile_recall_mean_of_pairs"] = round(float(np.mean(pairs)), 3)
    path = m3.RESULTS / "E-P6-DEV-1/summary.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    for k in ("false_alarms", "weaker_attacks", "balanced_accuracy"):
        print(k, *[f"  {n} {v}" for n, v in res[k].items()], sep="\n")


if __name__ == "__main__":
    main()
