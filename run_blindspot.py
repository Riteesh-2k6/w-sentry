"""
Blind-spot score: can we predict, before training any detector, which withheld attack
family experiment 4 will miss?

For each (dataset, held-out family), using only the data (no model), in the step-0
transformed space with the family removed from the reference pool:
  novelty     = median nearest-neighbour distance of the family's rows to the known pool,
                divided by the same for known rows (held out from the pool). High = far from
                everything seen, so an unknown score should flag it.
  nn_normal   = share of the family's rows whose nearest known neighbour is Normal. High =
                it will be labelled Normal (no alert).
Then Spearman-correlate the scores with exp4's saved metrics over the 16 families,
with bootstrap intervals and per-dataset correlations.

usage: python run_blindspot.py [--no-leaky] [--out data/processed/blindspot]
"""
import argparse
import json
import os
import sys

import numpy as np
from scipy.stats import spearmanr
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import RobustScaler

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from run_exp4_unknown import FAMILIES
from run_step0 import CONFIG as STEP0
from src.data.full_features import load

# Edge-IIoTset columns a 2026 audit names as shortcuts (see docs/NOVELTY_REVIEW.md)
LEAKY = {"edge": ["icmp.checksum", "icmp.seq_le", "tcp.ack", "tcp.ack_raw", "tcp.checksum", "tcp.seq"]}
POOL, PROBE = 20_000, 2_000  # ponytail: subsampled kNN, raise if intervals are too wide


def scores(X, fam, held, rng):
    known = np.flatnonzero(fam != held)
    rng.shuffle(known)
    pool, ref = known[:POOL], known[POOL:POOL + PROBE]
    probe = rng.permutation(np.flatnonzero(fam == held))[:PROBE]
    scaler = RobustScaler().fit(X[pool])
    Xp, Xh = scaler.transform(X[pool]), scaler.transform(X[probe])
    nn = NearestNeighbors(n_neighbors=1).fit(Xp)
    d_ref = nn.kneighbors(scaler.transform(X[ref]))[0][:, 0]
    d_held, i_held = nn.kneighbors(Xh)
    is_norm = fam[pool] == "Normal"
    d_norm = NearestNeighbors(n_neighbors=1).fit(Xp[is_norm]).kneighbors(Xh)[0][:, 0]
    d_att = NearestNeighbors(n_neighbors=1).fit(Xp[~is_norm]).kneighbors(Xh)[0][:, 0]
    eps = 1e-6
    return {"novelty": float((np.median(d_held) + eps) / (np.median(d_ref) + eps)),
            "nn_normal": float(np.mean(is_norm[i_held[:, 0]])),
            # low = sits inside a remaining attack family's region rather than near Normal
            "sibling": float((np.median(d_att) + eps) / (np.median(d_norm) + eps)),
            "n_probe": int(len(probe))}


def corr(a, b, rng, n_boot=2000):
    a, b = np.asarray(a), np.asarray(b)
    rho = spearmanr(a, b)[0]
    boots = []
    for _ in range(n_boot):
        i = rng.integers(0, len(a), len(a))
        if len(set(a[i])) > 1 and len(set(b[i])) > 1:
            boots.append(spearmanr(a[i], b[i])[0])
    lo, hi = np.nanpercentile(boots, [2.5, 97.5])
    return float(rho), float(lo), float(hi)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-leaky", action="store_true", help="drop the Edge-IIoTset shortcut columns")
    ap.add_argument("--out", default="data/processed/blindspot")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    rng = np.random.default_rng(0)

    rows = []
    for ds in FAMILIES:
        X, y, feats, raw = load(ds, max_rows=STEP0["max_rows"][ds], sample_seed=STEP0["sample_seed"], with_raw=True)
        if args.no_leaky and ds in LEAKY:
            keep = [i for i, f in enumerate(feats) if f not in LEAKY[ds]]
            X = X[:, keep]
        X = np.clip(np.sign(X) * np.log1p(np.abs(X)), -50, 50)  # step-0 transform
        fam = np.array([FAMILIES[ds].get(r, "Normal") for r in raw])
        for held in sorted(set(fam) - {"Normal"}):
            rows.append({"dataset": ds, "held_out": held, **scores(X, fam, held, rng)})
            print(rows[-1], flush=True)

    exp4 = json.load(open("data/processed/exp4/summary.json"))
    hyb_path = "data/processed/exp4_hybrid/summary.json"  # seed 0 only
    if os.path.exists(hyb_path):
        exp4.update(json.load(open(hyb_path)))
    models = [m for m in ("rf", "xgb", "hybrid") if all(f"{r['dataset']}/{r['held_out']}/{m}" in exp4 for r in rows)]
    # novelty scales differ by orders of magnitude between datasets: log, then z-score within dataset
    for ds in FAMILIES:
        v = np.log([r["novelty"] + 1e-3 for r in rows if r["dataset"] == ds])
        for r, z in zip([r for r in rows if r["dataset"] == ds], (v - v.mean()) / (v.std() + 1e-9)):
            r["novelty_z"] = float(z)
    lines = [f"Blind-spot scores vs experiment 4 ({'Edge shortcut columns dropped' if args.no_leaky else 'exp4 features'}).",
             f"Models: {', '.join(models)} (hybrid: seed 0 only).",
             "", "| dataset | family | novelty | novelty_z | nn_normal | sibling | " +
             " | ".join(f"{m} AUROC | {m} alerted" for m in models) + " |",
             "| --- " * (6 + 2 * len(models)) + "|"]
    for r in rows:
        for m in models:
            e = exp4[f"{r['dataset']}/{r['held_out']}/{m}"]
            for k in ("auroc_unknown", "detect_at_5pct_fpr", "alerted_as_attack"):
                r[f"{m}_{k}"] = e[k]["mean"]
        lines.append(f"| {r['dataset']} | {r['held_out']} | {r['novelty']:.2f} | {r['novelty_z']:+.2f} | "
                     f"{r['nn_normal']:.3f} | {r['sibling']:.2f} | " +
                     " | ".join(f"{r[f'{m}_auroc_unknown']:.3f} | {r[f'{m}_alerted_as_attack']:.3f}" for m in models) + " |")

    tests = [("novelty", "auroc_unknown", "+"), ("novelty_z", "auroc_unknown", "+"),
             ("novelty_z", "detect_at_5pct_fpr", "+"), ("sibling", "auroc_unknown", "+"),
             ("nn_normal", "alerted_as_attack", "-")]
    lines += ["", "Spearman rho [95% bootstrap CI], all 16 families, then within each dataset:", "",
              "| score | target | model | all | wsn | cic | edge |", "| --- | --- | --- | --- | --- | --- | --- |"]
    results = {}
    for s, t, sign in tests:
        for m in models:
            a, b = [r[s] for r in rows], [r[f"{m}_{t}"] for r in rows]
            rho, lo, hi = corr(a, b, rng)
            per = {ds: spearmanr([r[s] for r in rows if r["dataset"] == ds],
                                 [r[f"{m}_{t}"] for r in rows if r["dataset"] == ds])[0] for ds in FAMILIES}
            results[f"{s}~{m}_{t}"] = {"rho": rho, "ci": [lo, hi], "per_dataset": per, "expected_sign": sign}
            lines.append(f"| {s} | {t} | {m} | {rho:+.2f} [{lo:+.2f}, {hi:+.2f}] | "
                         + " | ".join(f"{per[d]:+.2f}" for d in FAMILIES) + " |")

    # leave one dataset out: learn a single threshold on the other two, predict the held dataset
    lodo_tests = [("novelty_z", "auroc_unknown", 0.8, "missed: AUROC < 0.8"),
                  ("nn_normal", "alerted_as_attack", 0.5, "silent: alerted < 0.5")]
    lines += ["", "Leave one dataset out: one threshold on the score, fit on two datasets, "
              "families correctly called on the third (correct / total):", "",
              "| score | outcome | model | wsn | cic | edge | total |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for s, t, cut, name in lodo_tests:
        for m in models:
            fail = np.array([r[f"{m}_{t}"] < cut for r in rows])
            sc = np.array([r[s] for r in rows])
            sc = -sc if s == "novelty_z" else sc  # both: high score = predicted failure
            dsv = np.array([r["dataset"] for r in rows])
            cells, tot = [], 0
            for ds in FAMILIES:
                tr, te = dsv != ds, dsv == ds
                cands = np.unique(sc[tr])
                bal = [np.mean([np.mean((sc[tr] >= c)[fail[tr]]) if fail[tr].any() else 1,
                                np.mean((sc[tr] < c)[~fail[tr]]) if (~fail[tr]).any() else 1]) for c in cands]
                c = cands[int(np.argmax(bal))]
                ok = int(np.sum((sc[te] >= c) == fail[te]))
                cells.append(f"{ok}/{te.sum()}")
                tot += ok
            results[f"lodo:{s}~{m}_{t}"] = {"cells": cells, "correct": tot}
            lines.append(f"| {s} | {name} | {m} | " + " | ".join(cells) + f" | {tot}/{len(rows)} |")

    tag = "noleaky" if args.no_leaky else "exp4feats"
    json.dump({"rows": rows, "correlations": results}, open(os.path.join(args.out, f"summary_{tag}.json"), "w"), indent=1)
    open(os.path.join(args.out, f"summary_{tag}.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
