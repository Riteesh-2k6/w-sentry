"""Exploratory analyses of Phase 4, planned in experiments/configs/p4_exploratory_plan.md before the captures existed. No verdict of E-P4-1 or E-P4-2 depends on this file.

python -m models.novelty.p4_explore    reads the stored unit files of E-P4-1 and E-P4-2, writes experiments/results/E-P4-EXP-1/summary.json
"""
import json
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import pandas as pd

from models.common import data as D
from models.compare import heldout as H
from models.compare import m3
from models.novelty import dev
from models.novelty import p4
from models.novelty import profile as P

OUT = m3.RESULTS / "E-P4-EXP-1/summary.json"
QUIET = ["iat_mean", "pkt_len_mean"]
KEY = ["exp_id", "device_id", "k", "family"]
RESAMPLES = 2000


def read(exp, name):
    return pd.read_csv(m3.RESULTS / exp / f"units_{name}.csv.gz").assign(set=name)


def same_rows(u, t):
    if not (u[KEY].astype(str).values == t[KEY].astype(str).values).all():
        raise ValueError("the unit file and the captures are not in the same order")


def put_back(f):
    """1. One left-out family: the profile with and without the two features that can rise when a device gets quieter. Threshold and profiles from development units only."""
    b, ids = dev.captures()
    s = json.loads(p4.SETS.read_text())
    ev = [e for v in s.values() for e in v if D.load_manifest(e)["p4_row"] in ("known_attacker", "same_device")]
    row, stored = {e: D.load_manifest(e)["p4_row"] for e in ev}, pd.concat([read("E-P4-2", n) for n in s])
    out = {}
    for name, feats in (("frozen", P.FEATURES), ("put_back", P.FEATURES + QUIET)):
        u, X, _ = dev.table(ids, feats)
        own, benign, dv = np.array([H.family(e) == f for e in u.exp_id]), (u.family == D.BENIGN).values, u.device_id.values
        fit, choose = benign & u.exp_id.isin(b["train"]).values & ~own, benign & u.exp_id.isin(b["val"]).values & ~own
        t = P.threshold(np.nan_to_num(dev.novelty(u, X, fit))[choose], dev.BUDGET)
        w, Y, _ = dev.table(ev, feats)
        z = np.zeros(len(w))
        for v in set(dv[fit]) & set(w.device_id):
            z[(w.device_id == v).values] = P.score(P.fit(X[fit & (dv == v)]), Y[(w.device_id == v).values])
        kind, target, quiet = w.exp_id.map(row).values, (w.family == f).values, (w.family == D.BENIGN).values
        A = kind == "known_attacker"
        same_rows(w[A], stored)
        called = [stored[f"{f}/p_s{k}"].values >= 0.5 for k in p4.SEEDS]
        out[name] = {"threshold": t, "recall_profile_or_classifier": float(np.mean([(c | (z[A] > t))[target[A]].mean() for c in called])), "fpr_profile_or_classifier": float(np.mean([(c | (z[A] > t))[quiet[A]].mean() for c in called])),
                     "same_device_captures_profile_only": {"attack_units": int((target & ~A).sum()), "recall": p4.rate(z > t, target & ~A), "fpr": p4.rate(z > t, quiet & ~A & w.exp_id.map({e: D.load_manifest(e)["attack_family"] == f for e in ev}).values)}}
    return out


def attacks(t, flags, start):
    """2, 3. One entry per attack: seconds from its start to the END of its first flagged unit, None if never flagged; one value per training seed."""
    out = []
    for (e, v), g in t[t.family != D.BENIGN].groupby(["exp_id", "device_id"], sort=False):
        hit = [g.index[f.loc[g.index]] for f in flags]
        out.append({"exp_id": e, "device_id": v, "family": g.family.iloc[0], "set": g["set"].iloc[0], "units": len(g), "unit_recall": float(np.mean([f.loc[g.index].mean() for f in flags])),
                    "seconds_to_first_flag": [round(float(t.at[h[0], "ts"]) + m3.UNIT_S - start[e], 1) if len(h) else None for h in hit]})
    return out


def digest(rows):
    s = [x for r in rows for x in r["seconds_to_first_flag"]]
    got = [x for x in s if x is not None]
    return {"attacks": len(rows), "found_by_every_seed": sum(None not in r["seconds_to_first_flag"] for r in rows), "found_by_no_seed": sum(set(r["seconds_to_first_flag"]) == {None} for r in rows),
            "unit_recall": float(np.average([r["unit_recall"] for r in rows], weights=[r["units"] for r in rows])),
            "median_seconds_when_found": float(np.median(got)) if got else None, "longest_seconds_when_found": max(got) if got else None}


def interval(rows, by_family):
    """6. 95 % interval of the unit recall, resampling whole captures (inside each family if by_family, then the mean over families)."""
    rng, groups = np.random.default_rng(0), [[r for r in rows if r["family"] == f] for f in H.FAMILIES] if by_family else [rows]
    draws = []
    for _ in range(RESAMPLES):
        pick = [[g[i] for i in rng.integers(0, len(g), len(g))] for g in groups]
        draws.append(np.mean([np.average([r["unit_recall"] for r in g], weights=[r["units"] for r in g]) for g in pick]))
    return [round(float(x), 4) for x in np.quantile(draws, [0.025, 0.975])]


def binary(t, flags, mask):
    """Benign against attack on the units that get a verdict, plus every attack unit: macro-F1, precision and recall of the attack class, false alarm rate; mean over seeds."""
    y, out = (t.family[mask] != D.BENIGN).values, []
    for f in flags:
        p = f[mask].values
        tp, fp, fn, tn = (p & y).sum(), (p & ~y).sum(), (~p & y).sum(), (~p & ~y).sum()
        out.append([(2 * tp / (2 * tp + fp + fn) + 2 * tn / (2 * tn + fp + fn)) / 2, tp / max(tp + fp, 1), tp / (tp + fn), fp / (fp + tn)])
    return {"attack_units": int(y.sum()), "benign_units": int((~y).sum()), **{k: float(v) for k, v in zip(("macro_f1", "precision", "recall", "fpr"), np.mean(out, 0))}}


def runs(ix):
    return int((np.diff(ix) > 1).sum() + 1) if len(ix) else 0


def main():
    s, fz = json.loads(p4.SETS.read_text()), json.loads(p4.FROZEN.read_text())
    ids = [e for v in s.values() for e in v]
    start = {}
    for e in ids:
        w = D.load_manifest(e)["label_windows"]
        if len(w) > 1:
            raise ValueError(f"{e}: more than one attack window")
        start[e] = w[0]["start_ts"] if w else None
    parts = [dev.table(v) for v in s.values()]
    u, X, ts = pd.concat([p[0] for p in parts], ignore_index=True), np.concatenate([p[1] for p in parts]), np.concatenate([p[2] for p in parts])
    t = pd.concat([read("E-P4-1", n) for n in s], ignore_index=True)
    same_rows(u, t)
    t["ts"] = ts
    known, attack = t.device_id.isin(fz["known_devices"]), t.family != D.BENIGN
    limit = fz["unseen_threshold"]
    base = [t[f"p_s{k}"] >= 0.5 for k in p4.SEEDS]
    method = [b.where(known, t.profile_score > limit) for b in base]
    out = {"status": "exploratory; no verdict of E-P4-1 or E-P4-2 depends on it", "plan": "experiments/configs/p4_exploratory_plan.md"}

    with ProcessPoolExecutor(7) as ex:
        out["1_features_put_back"] = dict(zip(H.FAMILIES, ex.map(put_back, H.FAMILIES)))

    verdict = (t.judged & (known | t.device_id.isin(p4.UNSEEN))) | (attack & (t.kind == "unseen_after"))
    out["binary_scores"] = {n: {k: {w: binary(t, f, verdict & (t.kind == k) & (t.set == n)) for w, f in (("method", method), ("frozen_classifier", base))} for k in ("known_attacker", "same_device", "unseen_after")} for n in s}

    q = pd.concat([read("E-P4-2", n) for n in s], ignore_index=True).merge(t[KEY + ["ts"]], on=KEY, how="left", validate="1:1")
    left_out = []
    for f in H.FAMILIES:
        part = q[(q.family == f)]
        prof = q[f"{f}/profile"] > fz["families"][f]["threshold"]
        left_out += attacks(part, [prof | (q[f"{f}/p_s{k}"] >= 0.5) for k in p4.SEEDS], start)
    rows = {"left_out_families": left_out, **{k: attacks(t[t.kind == k], method, start) for k in ("known_attacker", "same_device", "unseen_after", "unseen_inside")},
            "unseen_after_frozen_classifier": attacks(t[t.kind == "unseen_after"], base, start), "unseen_inside_frozen_classifier": attacks(t[t.kind == "unseen_inside"], base, start)}
    out["2_3_attacks"] = {k: {"all": digest(v), "by_family": {f: digest([r for r in v if r["family"] == f]) for f in H.FAMILIES if any(r["family"] == f for r in v)}, "attacks": v} for k, v in rows.items()}
    out["6_intervals_95"] = {"note": "captures resampled, not units; two seeds on one testbed, and 6 to 42 captures per group: a rough guide only. The seven families are held fixed: the first interval shows no uncertainty about which families are chosen",
                             "left_out_mean_family_recall": interval(left_out, True), **{f"{k}_unit_recall": interval(rows[k], False) for k in ("known_attacker", "same_device", "unseen_after")}}

    stable, inside = [], []
    for (e, v), g in t[t.device_id.isin(p4.UNSEEN)].groupby(["exp_id", "device_id"], sort=False):
        ix, w = g.index.values, g.watch.values
        top, spread = P.fit(X[ix][w])
        quiet = ix[g.judged.values & ~attack[ix].values]
        over = np.maximum(X[quiet] - top, 0) / spread
        hit = np.where(over.max(1) > limit)[0]
        any_ = np.where(over.max(1) > 0)[0]
        if g.kind.iloc[0] != "unseen_inside" or not attack[ix].any():
            m = D.load_manifest(e)
            end = m["capture"]["first_packet_ts"] + m["requested_duration_s"]  # the recorder stops the containers after this moment, a few seconds later: their closing connections are no device behaviour
            stable.append({"exp_id": e, "device_id": v, "judged_benign": len(quiet), "above_range": len(any_), "flagged": len(hit), "flagged_while_containers_stop": int((ts[quiet[hit]] + m3.UNIT_S > end).sum()), "runs_above_range": runs(any_), "runs_flagged": runs(hit),
                           "leading_features": pd.Series([P.FEATURES[j] for j in over[any_].argmax(1)]).value_counts().to_dict() if len(any_) else {},
                           "seconds_after_first_packet_of_flagged": [round(float(ts[quiet[h]] - ts[ix[w][0]]), 0) for h in hit]})
        else:
            clean = P.fit(X[ix][w & ~attack[ix].values])
            after = t.index[(t.set == g.set.iloc[0]) & (t.kind == "unseen_after") & (t.device_id == v) & attack]
            hurt = (top - clean[0]) / clean[1]
            inside.append({"exp_id": e, "device_id": v, "family_inside": g.family[attack[ix].values].iloc[0], "attack_bins_inside": int(attack[ix].sum()), "largest_rise_in_spreads": round(float(hurt.max()), 2), "feature": P.FEATURES[int(hurt.argmax())],
                           "features_raised": int((hurt > 0).sum()), "recall_of_the_attack_inside_with_a_clean_profile": float((P.score(clean, X[ix[attack[ix].values]]) > limit).mean()),
                           "later_attack_family": t.family[after[0]], "later_attack_recall_with_this_profile": float((P.score((top, spread), X[after]) > limit).mean()), "later_attack_recall_with_a_clean_profile": float((P.score(clean, X[after]) > limit).mean())})
    out["4_profile_stability"], out["5_attack_inside_observation"] = stable, inside
    m3.write_json(OUT, out)
    return out


if __name__ == "__main__":
    r = main()
    for f, v in r["1_features_put_back"].items():
        print(f"{f:17s}", {n: (round(x["recall_profile_or_classifier"], 3), round(x["fpr_profile_or_classifier"], 4), "same device", x["same_device_captures_profile_only"]) for n, x in v.items()})
    for k, v in r["2_3_attacks"].items():
        print(k, v["all"], {f: (x["attacks"], x["found_by_every_seed"], x["median_seconds_when_found"], x["longest_seconds_when_found"]) for f, x in v["by_family"].items()})
    print(json.dumps(r["binary_scores"], indent=1))
    print(json.dumps(r["6_intervals_95"], indent=1))
    print(pd.DataFrame(r["4_profile_stability"]).drop(columns="exp_id").groupby("device_id")[["judged_benign", "above_range", "flagged", "flagged_while_containers_stop", "runs_above_range", "runs_flagged"]].sum().to_string())
    print([(x["device_id"], x["leading_features"], x["seconds_after_first_packet_of_flagged"]) for x in r["4_profile_stability"] if x["above_range"]])
    print(pd.DataFrame(r["5_attack_inside_observation"]).drop(columns="exp_id").to_string())
