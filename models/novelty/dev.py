"""E-P4-DEV-1: range profiles on development captures only (seeds 7, 11, 13). Exploratory; no seed-17, -19, -23, -29 or -31 capture is read.

python -m models.novelty.dev    writes experiments/results/E-P4-DEV-1/summary.json

Part 1, attack families never seen: profile and classifier are fitted without family f, thresholds come from the benign validation units (seed 13) of the other captures, recall is over every unit of f in the
development captures. Part 2, short profiles: a device is profiled from 150 consecutive benign bins (300 s, joined from 160 s captures of one seed) and judged on its other bins of that seed.
"""
import json
from concurrent.futures import ProcessPoolExecutor

import numpy as np
import torch

from models.compare import heldout as H
from models.compare import m3
from models.novelty import profile as P

OUT = m3.RESULTS / "E-P4-DEV-1/summary.json"
SEEDS_ALLOWED = {7, 11, 13}
BUDGET = 0.005  # half of the registered 1 %, the classifier spends the rest
CLASSIFIER, SHORT = "tcn_2s", 150


def captures():
    b = H.base()
    ids = b["train"] + b["val"] + [H.PORT_SCAN_S7]
    for e in ids:  # the captures of attacking devices carry no ATTACK_SEED: they are named in the split, checked by its test
        s = m3.D.load_manifest(e)["generator_config"].get("ATTACK_SEED")
        if s not in (None, "") and int(s) not in SEEDS_ALLOWED:
            raise ValueError(f"{e}: seed {s} is not a development seed")
    return b, ids


def table(ids, features=P.FEATURES):
    rows = [r for e in ids for r in m3.bins(e, m3.UNIT_S)[0]]
    return m3.units(ids), P.matrix(rows, features), np.array([r["bin_start_ts"] for r in rows], float)


def novelty(u, X, fit_rows):
    """Score of every unit against the profile of its own device, fitted on the rows in fit_rows. A device without rows gets no score (nan)."""
    s, dev = np.full(len(u), np.nan), u.device_id.values
    for v in np.unique(dev):
        if (fit_rows & (dev == v)).any():
            s[dev == v] = P.score(P.fit(X[fit_rows & (dev == v)]), X[dev == v])
    return s


def family(f):
    torch.set_num_threads(1)
    b, ids = captures()
    u, X, _ = table(ids)
    own = np.array([H.family(e) == f for e in u.exp_id])
    benign, train, val = (u.family == m3.D.BENIGN).values, u.exp_id.isin(b["train"]).values, u.exp_id.isin(b["val"]).values
    fit, choose, target, fpr_on = benign & train & ~own, benign & val & ~own, (u.family == f).values, benign & own
    s = novelty(u, X, fit)
    silent = novelty(u, table(ids, P.FEATURES + ["iat_mean", "pkt_len_mean"])[1], fit)  # not used: iat_mean rises when a device becomes quieter; sizes that shortcut
    r = {"attack_units": int(target.sum()), "benign_units": int(fpr_on.sum())}

    def add(name, flags):
        flags = np.atleast_2d(flags)
        r[name] = {"recall": float(np.mean([x[target].mean() for x in flags])), "fpr": float(np.mean([x[fpr_on].mean() for x in flags])), "recall_by_seed": [float(x[target].mean()) for x in flags]}

    def at(q, share):
        return np.nan_to_num(q) > P.threshold(np.nan_to_num(q)[choose], share)

    cfg = H.split_cfg(H.all_models(), "family_" + f)
    runs = json.loads((m3.RESULTS / H.EXP / "training.json").read_text())
    soft, attack, called = [], [], []
    for seed in cfg["seeds"]:
        for task in cfg["tasks"]:
            path = m3.ckpt_path(cfg, CLASSIFIER, task, seed)
            if m3.sha256(path) != runs[f"family_{f}/{CLASSIFIER}/{task}/s{seed}"]["sha256"]:
                raise ValueError(f"{path} is not the trained file")
            z = m3.Frozen(path, task)
            x, unit, order = m3.inputs(cfg["models"][CLASSIFIER]["data"], "tcn", z.scaler, ids, u)
            p = m3.decide(len(u), unit, order, z.predict(x))
            if task == "binary":
                called.append(p[:, 1] >= 0.5)
            else:
                soft.append(1 - p.max(1))
                attack.append(1 - p[:, 0])
    prof = at(s, BUDGET)
    add("profile", prof)
    add("profile_with_silence_features", at(silent, BUDGET))
    add("classifier", called)
    add("classifier_or_profile", [c | prof for c in called])
    add("max_softmax_fpr1", [at(q, 0.01) for q in soft])
    add("attack_score_fpr1", [at(q, 0.01) for q in attack])
    r["profile_threshold"] = P.threshold(s[choose], BUDGET)
    return r


def short_profiles():
    _, ids = captures()
    u, X, t = table(ids)
    seed = u.exp_id.map({e: m3.D.load_manifest(e)["generator_config"].get("ATTACK_SEED") for e in ids}).astype(float).values
    out = {}
    for v in sorted(set(u.device_id)):
        res = []
        for sd in sorted(SEEDS_ALLOWED):
            ix = np.where((u.device_id == v) & (seed == sd) & (u.family == m3.D.BENIGN))[0]
            ix = ix[np.argsort(t[ix])]
            for st in range(0, len(ix) - SHORT - 60, 60):
                s = P.score(P.fit(X[ix[st:st + SHORT]]), X[np.r_[ix[:st], ix[st + SHORT:]]])
                res.append([float((s > q).mean()) for q in (0, 0.5, 1, 2)])
        if res:
            out[v] = {"profiles": len(res), **{f"fpr_at_{q}": [round(float(a), 4), round(float(b), 4)] for q, a, b in zip((0, 0.5, 1, 2), np.mean(res, 0), np.max(res, 0))}}
    return out


if __name__ == "__main__":
    with ProcessPoolExecutor(4) as ex:
        short, fams = ex.submit(short_profiles), dict(zip(H.FAMILIES, ex.map(family, H.FAMILIES)))
        names = [k for k, v in fams["flood_tcp"].items() if isinstance(v, dict)]
        r = {"status": "exploratory, development captures only", "features": P.FEATURES, "families": fams, "fpr_format": "[mean, worst] over profiles", "short_profiles": short.result(),
             "mean": {n: {k: float(np.mean([f[n][k] for f in fams.values()])) for k in ("recall", "fpr")} for n in names}}
    m3.write_json(OUT, r)
    print(json.dumps(r["mean"], indent=1))
    for f, v in fams.items():
        print(f"{f:17s}", {n: round(v[n]["recall"], 2) for n in names}, "thr", round(v["profile_threshold"], 3))
