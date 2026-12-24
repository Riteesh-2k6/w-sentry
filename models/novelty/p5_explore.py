"""E-P5-EXP-1: exploratory, written after E-P5-1 was scored and reviewed. Changes no verdict. Run: python -m models.novelty.p5_explore

What the two registered rates rest on: one feature, the units after an attack, the plug's rare events, attacks instead of units.
"""
import json

import numpy as np
import pandas as pd

from models.common import data as D
from models.common.config import REPO_ROOT
from models.novelty import dev, p4
from models.novelty import profile as P

RES = REPO_ROOT / "experiments/results"
TARGET, WINDOW_S = "smart-plug-01", 16


def exceed(X, watch):
    top, spread = P.fit(X[watch])
    return np.maximum(X - top, 0) / spread


def one_set(name, ids):
    u, X, _ = dev.table(ids)
    d = pd.read_csv(RES / f"E-P5-1/units_{name}.csv.gz")
    keep = u.device_id.isin(d.device_id.unique()).values
    u, X = u[keep].reset_index(drop=True), X[keep]
    if not (u[["exp_id", "device_id", "k", "family"]] == d[["exp_id", "device_id", "k", "family"]]).all().all():
        raise ValueError("the stored units are not these units")
    E = np.zeros_like(X)
    for _, g in d.groupby(["exp_id", "device_id"], sort=False):
        E[g.index] = exceed(X[g.index], d.watch.values[g.index])
    s = np.where(d.judged, E.max(1), np.nan)
    if not np.allclose(s, d.profile_score, equal_nan=True, atol=1e-9):
        raise ValueError("the profile scores do not reproduce")
    win = {e: D.load_manifest(e)["label_windows"] for e in ids}
    begin = d.exp_id.map({e: w[0]["start_ts"] for e, w in win.items() if w})
    end = d.exp_id.map({e: w[0]["end_ts"] for e, w in win.items() if w})
    first = d.groupby(["exp_id", "device_id"]).ts.transform("min")
    plug, attack = d.device_id == TARGET, d.family != D.BENIGN
    ben, att = plug & d.judged & ~d.after_stop & ~attack, plug & attack
    after = ben & (d.ts >= end - 2) & (d.ts < end + WINDOW_S)
    forest = np.stack([d[f"forest_s{i}"] >= 0.5 for i in p4.SEEDS])
    feats = np.array(P.FEATURES)
    hit, topic = s > 0.5, att & (d.family == "mqtt_topic_abuse")
    out = {"forest_benign": {"units_within_16s_after_attack": int(after.sum()), "fpr_there": float(forest[:, after].mean()), "units_elsewhere": int((ben & ~after).sum()), "flags_elsewhere_by_seed": forest[:, ben & ~after].sum(1).tolist()},
           "profile_flags": {"within_16s_after_attack": int((hit & after).sum()), "elsewhere": int((hit & ben & ~after).sum()), "in_benign_captures": int((hit & ben & begin.isna()).sum())},
           "benign_units_in_benign_captures": int((ben & begin.isna()).sum()), "benign_hours_judged": float(ben.sum() * 2 / 3600),
           "forest_flags_inside_observation_later_than_60s": int(forest[:, plug & d.watch & (d.ts - first > 60)].sum()), "forest_flags_inside_observation": int(forest[:, plug & d.watch].sum())}
    out["alarms"] = [{"exp_id": d.exp_id[i], "score": round(float(s[i]), 3), "from_attack_start_s": None if pd.isna(begin[i]) else round(float(d.ts[i] - begin[i]), 1), "from_attack_end_s": None if pd.isna(end[i]) else round(float(d.ts[i] - end[i]), 1),
                      "features_above": {feats[j]: [round(float(np.expm1(X[i, j])), 1), round(float(np.expm1(X[(d.exp_id == d.exp_id[i]) & plug & d.watch, j].max())), 1)] for j in np.flatnonzero(E[i] > 0.5)}} for i in np.flatnonzero(hit & ben)]
    out["misses"] = [{"exp_id": d.exp_id[i], "family": d.family[i], "score": round(float(s[i]), 3), "from_attack_start_s": round(float(d.ts[i] - begin[i]), 1)} for i in np.flatnonzero(att & ~hit)]
    out["topic_abuse"] = {"units": int(topic.sum()), "found": int((hit & topic).sum()), "median_score": float(np.median(s[topic])), "found_by_pkt_len_max_alone": int((((E > 0.5).sum(1) == 1) & (E[:, list(feats).index("pkt_len_max")] > 0.5) & topic).sum())}
    no = np.delete(E, list(feats).index("pkt_len_max"), 1).max(1) > 0.5
    out["without_pkt_len_max"] = {"topic_recall": float(no[topic].mean()), "recall": float(no[att].mean()), "attacks_found": int(pd.Series(no[att]).groupby(d.exp_id[att].values).any().sum())}
    out["forest_first_flag_unit"] = {}
    for f in sorted(set(d.family[att])):
        n = []
        for _, g in d[att & (d.family == f)].groupby("exp_id"):
            for i in p4.SEEDS:
                h = np.flatnonzero(forest[i][g.index])
                n.append(int(h[0]) + 1 if len(h) else None)
        out["forest_first_flag_unit"][f] = n
    out["median_score_by_family"] = {f: round(float(np.median(s[att & (d.family == f)])), 2) for f in sorted(set(d.family[att]))}
    return out


if __name__ == "__main__":
    sets = json.loads((REPO_ROOT / "experiments/configs/p5_sets.json").read_text())
    res = {k: one_set(k, v) for k, v in sets.items()}
    path = RES / "E-P5-EXP-1/summary.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(res, indent=None))
