"""E-P6-1 to E-P6-3 again with separate code, written from experiments/configs/p6_protocol.md and committed before the scoring.
Imports nothing from models/novelty. Own code: profile, observation time, attack windows (manifest), rare activity (device log), masks, rates, verdicts.
Shared with the scorer: the 2 s bins of timebins.py and, from units_*.csv.gz, the probabilities of the network and the forest.
Run: python -m models.novelty.p6_recompute"""
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, "feature-extractor/python")
import timebins  # noqa: E402

R, W = Path("experiments/results/E-P6-1"), 2.0
DEVICES = ["door-sensor-01", "voice-assistant-01", "energy-meter-01", "lamp-01"]
FZ = json.loads(Path("experiments/configs/p4_frozen.json").read_text())


def one_device(e, v, rows, man):
    """The units of one device in one capture that count, with the profile's decision."""
    d = pd.DataFrame(rows).sort_values("bin_start_ts")
    t, packets = d.bin_start_ts.astype(float).to_numpy(), d.fwd_pkts.astype(float).to_numpy() + d.bwd_pkts.astype(float).to_numpy()
    X = np.log(1 + d[FZ["features"]].astype(float).to_numpy())
    start = np.flatnonzero(packets > 0)[0]
    seen = X[start:start + FZ["observe_bins"]]
    z = (X - seen.max(axis=0)) / np.clip(seen.std(axis=0), FZ["min_spread"], None)
    judged = np.arange(len(t)) > start + FZ["observe_bins"]
    before_stop = t + W <= man["capture"]["containers_stop_ts"]
    log = Path(f"dataset/raw/{e}/logs/{v}.log").read_text(encoding="utf-8")
    ev = [json.loads(x) for x in re.findall(r"\{.*\}", log)]
    a, b = (next(x["ts"] for x in ev if x["event"] == f"activity_{w}" and x.get("rare")) for w in ("start", "stop"))
    rare = (t < b + 4) & (t + W > a - 4)
    ip = next(x["ip"] for x in man["devices"] if x["device_id"] == v)
    win = [w for w in man["label_windows"] if w["attacker_ip"] == ip]
    assert len(win) == (1 if man["label_windows"] else 0), (e, v, win)
    attack, after, family, level = np.zeros(len(t), bool), np.zeros(len(t), bool), "benign", "none"
    if win:
        attack = (t <= win[0]["end_ts"]) & (t + W > win[0]["start_ts"])
        end = t[attack].max() + W
        after, family = (t >= end) & (t < end + 16), win[0]["label"]
        level = next(x["level"] for x in man["attacks"] if x["device_id"] == v)
    benign = judged & (packets > 0) & ~attack & ~after & before_stop & ~rare
    hit = attack & before_stop & (d.attack_pkts.astype(int).to_numpy() > 0)
    return pd.DataFrame({"exp_id": e, "device_id": v, "k": d.bin_index.astype(int).to_numpy(), "benign": benign, "hit": hit, "family": family, "level": level, "profile": judged & (z.max(axis=1) > FZ["unseen_threshold"])})


def recompute(name, ids):
    out = []
    for e in ids:
        man = json.loads(Path(f"dataset/manifests/{e}.json").read_text())
        rows = timebins.exp_bins(e, W)[0]
        out += [one_device(e, v, [r for r in rows if r["device_id"] == v], man) for v in DEVICES]
    d = pd.concat(out)
    p = pd.read_csv(R / f"units_{name}.csv.gz")
    d = d.merge(p[["exp_id", "device_id", "k"] + [f"{m}_s{s}" for m in ("network", "forest") for s in (0, 1, 2)]], on=["exp_id", "device_id", "k"], how="left", validate="1:1")
    flags = {"profile": d[["profile"]].to_numpy(float), **{m: (d[[f"{m}_s{s}" for s in (0, 1, 2)]].to_numpy() >= 0.5).astype(float) for m in ("network", "forest")}}
    r = {"units": d[d.benign].device_id.value_counts().to_dict()}
    for m, f in flags.items():
        d["f"] = f.mean(axis=1)
        fpr, rec = d[d.benign].groupby("device_id").f.mean(), d[d.hit].groupby(["level", "device_id", "family"]).f.mean()
        assert len(rec) == 56, (name, len(rec))
        r[m] = {"fpr": fpr.to_dict(), "recall": rec.groupby("level").mean().to_dict(), "ba": float(((rec["usual"].groupby("device_id").mean() + 1 - fpr) / 2).mean())}
    return r


if __name__ == "__main__":
    sets, v = json.loads(Path("experiments/configs/p6_sets.json").read_text()), json.loads((R / "summary.json").read_text())["hypotheses"]
    got = {n: recompute(n, ids) for n, ids in sets.items()}
    full = json.loads((R / "sets.json").read_text())
    mine = {"E-P6-1": {f"{n}/{d}": g["profile"]["fpr"][d] for n, g in got.items() for d in DEVICES},
            "E-P6-2": {f"{n}/{lv}": g["profile"]["recall"][lv] for n, g in got.items() for lv in ("usual", "tenth")},
            "E-P6-3": {f"{n}/{m}": g["profile"]["ba"] - g[m]["ba"] for n, g in got.items() for m in ("network", "forest")}}
    worst = 0
    for h, rows in mine.items():
        assert set(rows) == set(v[h]["values"]), h
        for k, x in rows.items():
            lim = {"E-P6-1": 0.02, "E-P6-2": 0.80 if k.endswith("usual") else 0.60, "E-P6-3": 0.10}[h]
            good = x <= lim + 1e-12 if h == "E-P6-1" else x >= lim - 1e-12
            worst = max(worst, abs(x - v[h]["values"][k]))
            print(f"{h} {k:28s} mine {x:.6f} scorer {v[h]['values'][k]:.6f} limit {lim} {'met' if good else 'MISSED'}")
        print(h, "scorer's verdict:", v[h]["verdict"])
    for n, g in got.items():
        print(n, "counted benign units, mine", {d: g["units"][d] for d in DEVICES}, "scorer", full[n]["units"])
        for m in ("network", "forest"):
            q = full[n]["methods"][m]
            worst = max(worst, abs(g[m]["ba"] - q["balanced_accuracy"]["usual"]), *(abs(g[m]["fpr"][d] - q["fpr"][d]) for d in DEVICES))
    print("largest difference", worst)
