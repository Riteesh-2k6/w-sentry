"""E-P6-EXP-1, exploratory, written after the scoring of E-P6-1; changes no verdict: what runs when the profile raises a false alarm, and which feature carries it;
and, after the review, how much of the margin over the classifiers is their delay at the start of an attack.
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


def later(t, good, lo):
    """Balanced accuracy at the usual setting and recall, with only the attack units from position lo (0 = first unit of the attack) on; FPR as registered."""
    a = t[(t.family != "benign") & t.device_id.isin(p6.NEW)]
    at = a[(a.k - a.groupby(["exp_id", "device_id"]).k.transform("min") >= lo) & a.holds & ~a.after_stop & (a.level == "usual")]
    out = {}
    for m, cols in {"profile": ["alarm"], **{m: [f"{m}_s{s}" for s in p6.p4.SEEDS] for m in p6.MODELS}}.items():
        hit = lambda g: (g[cols] >= 0.5).mean(axis=1)  # noqa: B023, E731
        b = t[good & t.device_id.isin(p6.NEW)]
        fpr, rec = hit(b).groupby(b.device_id).mean(), hit(at).groupby([at.device_id, at.family]).mean()
        out[m] = {"recall": float(rec.mean()), "balanced_accuracy": float(((rec.groupby("device_id").mean() + 1 - fpr) / 2).mean())}
    return {**out, "pairs": len(rec), "margin": {m: out["profile"]["balanced_accuracy"] - out[m]["balanced_accuracy"] for m in p6.MODELS}}


def known(t, good, acts, v, kind):
    """Counted units and alarms while `kind` runs, by whether it had occurred in the observation time."""
    out = {"seen": [0, 0], "not seen": [0, 0]}
    for e, g in t[t.device_id == v].groupby("exp_id"):
        runs = np.zeros(len(g), bool)
        for k, _, a, b in acts[e, v]:
            runs |= (k == kind) & p6.overlaps(g.ts.values, a, b)
        c, o = runs & good[g.index].values, out["seen" if (runs & g.watch.values).any() else "not seen"]
        o[0] += int(c.sum())
        o[1] += int((c & g.alarm.values).sum())
    return {k: {"counted": n, "alarms": a} for k, (n, a) in out.items()}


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
    out["voice_assistant_music"], out["lamp_dimming"] = known(t, good, acts, "voice-assistant-01", "music"), known(t, good, acts, "lamp-01", "dimming")
    out["attack_units_from_position"] = {lo: later(t, good, lo) for lo in (0, 4, 6, 8)}
    first = t[(t.family != "benign") & new & (t.level == "usual") & t.holds & (t.k == t[t.family != "benign"].groupby(["exp_id", "device_id"]).k.transform("min").reindex(t.index))]
    out["recall_in_the_first_unit"] = {m: float((first[[f"{m}_s{s}" for s in p6.p4.SEEDS]] >= 0.5).to_numpy().mean()) for m in p6.MODELS}
    ts = {e: np.array(sorted(set(g.ts[g.family != "benign"]))) for e, g in t.groupby("exp_id")}
    b = t[good & (t.device_id == "broker")]
    near = np.array([len(ts[e]) > 0 and np.abs(ts[e] - x).min() <= 20 for e, x in zip(b.exp_id, b.ts)])
    out["broker"] = {"counted": len(b), "alarms": int(b.alarm.sum()), "counted_within_20_s_of_an_attack_unit": int(near.sum()), "alarms_within_20_s": int((b.alarm & near).sum())}
    return out


if __name__ == "__main__":
    r = {n: one(n) for n in ("P6-43", "P6-47")}
    m3.write_json(m3.RESULTS / "E-P6-EXP-1/summary.json", r)
    for n, x in r.items():
        print(n, x["broker"], x["voice_assistant_music"], x["lamp_dimming"], x["recall_in_the_first_unit"], *x["attack_units_from_position"].items(), *[(v, d["alarms"], d["captures_with_alarm"], d["alarms_by_activity"], d["alarms_carried_by_one_feature"], d["rare_units_flagged"], d["rare_units"]) for v, d in x["devices"].items()], sep="\n  ")
