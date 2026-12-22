"""Logistic regression beside the registered comparison (text: experiments/configs/m3_independent_addendum_logreg.md). No part in any verdict.

python -m models.compare.logreg train      fit, write m3_frozen_logreg.json
python -m models.compare.logreg seed17     into experiments/results/E-M3-CMP-1-logreg/
python -m models.compare.logreg campaign   after `m3 campaign`, on the same sets, into experiments/results/E-M3-CMP-2-logreg/
"""
import argparse
import json

import numpy as np
import pandas as pd

from models.common.config import REPO_ROOT, load_config
from models.compare import m3
from models.tcn.m3_verdicts import ms

CONFIG = REPO_ROOT / "experiments/configs/m3_compare_logreg.json"
FROZEN = REPO_ROOT / "experiments/configs/m3_frozen_logreg.json"


def nine():
    """The seven registered models and these two: (config, frozen models, names of the registered seven, which define the common set)."""
    cfg, extra = load_config(m3.CONFIG), load_config(CONFIG)
    return ({**cfg, "models": {**cfg["models"], **extra["models"]}}, {**m3.load_frozen(cfg), **m3.load_frozen(extra, FROZEN)}, list(cfg["models"]))


def beside(cfg, frozen, exp_ids, registered, name):
    """Score on the unit list and common set that the registered run wrote; its files are read, never written."""
    seven = list(load_config(m3.CONFIG)["models"])
    res, u, pred, _, truth = m3.score_set(cfg, frozen, exp_ids)
    old = pd.read_csv(registered / f"units_{name}.csv.gz")
    pd.testing.assert_frame_equal(old[list(u.columns)], u)
    common = np.logical_and.reduce([old[f"{m}|binary|s0"].values >= 0 for m in seven])
    for m in cfg["models"]:
        if (pred[m, "binary", 0][common] < 0).any():
            raise ValueError(f"{m} has no output on part of the registered common set")
    labels = next(iter(frozen.values())).labels
    res["common"] = {"n": int(common.sum()), "definition": "the registered seven models"}
    res["metrics"], res["difference_to_tcn_2s"] = {}, {}
    for view, mask in (("common", common), ("all", np.ones(len(u), bool))):
        for t in cfg["tasks"]:
            L = m3.names(labels, t)
            ref = [m3.scores(truth[t][mask], old[f"tcn_2s|{t}|s{s}"].values[mask], L)["macro_f1_present"] for s in cfg["seeds"]]
            for m in cfg["models"]:
                r = {f"s{s}": m3.scores(truth[t][mask], pred[m, t, s][mask], L) for s in cfg["seeds"]}
                res["metrics"].setdefault(view, {}).setdefault(t, {})[m] = r
                res["difference_to_tcn_2s"][f"{view}/{t}/{m}"] = ms([x["macro_f1_present"] - y for x, y in zip(r.values(), ref)])
    res["status"] = "added later, no verdict (m3_independent_addendum_logreg.md)"
    return res, u, pred


def main(step):
    cfg = load_config(CONFIG)
    if step == "train":
        m3.train_all(cfg, 4, FROZEN)
        return
    frozen = m3.load_frozen(cfg, FROZEN)
    if step == "seed17":
        done, out = m3.RESULTS / "E-M3-CMP-1", m3.RESULTS / "E-M3-CMP-1-logreg"
        sets = {"S17": json.loads((REPO_ROOT / cfg["split"]).read_text())["splits"]["test"]["exp_ids"]}
    else:
        done, out = m3.RESULTS / "E-M3-CMP-2", m3.RESULTS / "E-M3-CMP-2-logreg"
        m3.refuse_second_scoring(out)
        sets = {k: v["exp_ids"] for k, v in json.loads((done / "summary.json").read_text())["sets"].items()}
    scored = {k: beside(cfg, frozen, e, done, k) for k, e in sets.items()}

    def write(folder):
        for k, (res, u, pred) in scored.items():
            m3.dump_set(folder, k, res, u, pred)
    write(out) if step == "seed17" else m3.publish(out, write)
    for k, (res, *_) in scored.items():
        print(k, m3.table(cfg, res), sep="\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["train", "seed17", "campaign"])
    main(ap.parse_args().step)
