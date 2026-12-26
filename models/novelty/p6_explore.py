"""E-P6-EXP-1, exploratory, written after the scoring of E-P6-1; changes no verdict: what runs when the profile raises a false alarm, and which feature carries it.
Run: python -m models.novelty.p6_explore -> experiments/results/E-P6-EXP-1/summary.json"""
from collections import Counter

import numpy as np
import pandas as pd

from models.compare import m3
from models.novelty import p6
from models.novelty import profile as P


def counts(g, by):
    c = Counter(by(r) for r in g.itertuples())
    return {k: n for k, n in c.most_common()}


def one(name):
    t = pd.read_csv(p6.OUT / f"units_{name}.csv.gz")
    t["alarm"] = t.profile_score > 0.5
    good, new = p6.scored(t), t.device_id.isin(p6.NEW)
    acts = {(e, v): p6.activities(e, v) for e in t.exp_id.unique() for v in p6.NEW}
    running = lambda r: "+".join(sorted({k for k, _, a, b in acts[r.exp_id, r.device_id] if p6.overlaps(r.ts, a, b)})) or "nothing logged"  # noqa: E731
    alone = lambda r: "+".join(f for f in P.FEATURES if getattr(r, f"without_{f}") <= 0.5) or "several"  # noqa: E731
    out = {"devices": {}}
    for v in p6.NEW:
        g = t[good & (t.device_id == v)]
        rare = t[new & (t.device_id == v) & t.rare & t.judged & t.active & (t.family == "benign") & ~t.after_stop]
        out["devices"][v] = {"counted": len(g), "alarms": int(g.alarm.sum()), "captures_with_alarm": int(g[g.alarm].exp_id.nunique()), "median_score_of_alarms": float(g[g.alarm].profile_score.median()),
                             "counted_by_activity": counts(g, running), "alarms_by_activity": counts(g[g.alarm], running), "alarms_carried_by_one_feature": counts(g[g.alarm], alone),
                             "rare_units": len(rare), "rare_units_flagged": int(rare.alarm.sum())}
    ts = {e: np.array(sorted(set(g.ts[g.family != "benign"]))) for e, g in t.groupby("exp_id")}
    b = t[good & (t.device_id == "broker")]
    near = np.array([len(ts[e]) > 0 and np.abs(ts[e] - x).min() <= 20 for e, x in zip(b.exp_id, b.ts)])
    out["broker"] = {"counted": len(b), "alarms": int(b.alarm.sum()), "counted_within_20_s_of_an_attack_unit": int(near.sum()), "alarms_within_20_s": int((b.alarm & near).sum())}
    return out


if __name__ == "__main__":
    r = {n: one(n) for n in ("P6-43", "P6-47")}
    m3.write_json(m3.RESULTS / "E-P6-EXP-1/summary.json", r)
    for n, x in r.items():
        print(n, x["broker"], *[(v, d["alarms"], d["captures_with_alarm"], d["alarms_by_activity"], d["alarms_carried_by_one_feature"], d["rare_units_flagged"], d["rare_units"]) for v, d in x["devices"].items()], sep="\n  ")
