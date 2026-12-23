"""mqtt_topic_abuse on seed 17: precision and where the false positives lie, for all nine models on the same units.

python -m models.compare.topic_errors      reads the saved decisions, loads no model; writes experiments/results/E-M3-CMP-1/topic_errors.json
"""
import json

import numpy as np
import pandas as pd

from models.common import data as D
from models.common.config import load_config
from models.compare import logreg, m3

CLS, WINDOW = "mqtt_topic_abuse", 8
S17, S17_LR = m3.RESULTS / "E-M3-CMP-1", m3.RESULTS / "E-M3-CMP-1-logreg"
KEYS = ["exp_id", "device_id", "k", "family"]


def place(k, active, attack):
    """Where a wrongly called unit lies in its device's sequence. `active`: units with traffic, `attack`: attack units of this device in this capture.
    after_attack: an attack unit is among the 7 before it. end_of_phase: traffic just stopped, i.e. the unit is the last with traffic before a pause
    or lies in the first 7 units of one. other: the rest."""
    if any(k - WINDOW < a < k for a in attack):
        return "after_attack"
    if k in active and k + 1 not in active or k not in active and any(k - WINDOW < a < k for a in active):
        return "end_of_phase"
    return "other"


def main():
    names = list(load_config(m3.CONFIG)["models"]) + list(load_config(logreg.CONFIG)["models"])
    u = pd.concat([pd.read_csv(S17 / "units_S17.csv.gz"), pd.read_csv(S17_LR / "units_S17.csv.gz").drop(columns=KEYS)], axis=1)
    labels = json.loads((S17 / "metrics_S17.json").read_text())["metrics"]["all"]["multiclass"]["tcn_2s"]["s0"]["confusion_matrix"]["labels"]
    c, active, out = labels.index(CLS), {}, {"class": CLS, "units": int((u.family == CLS).sum()), "definition": place.__doc__, "views": {}}
    for e in dict.fromkeys(u.exp_id):
        for r in m3.bins(e, m3.UNIT_S)[0]:
            if r["active"]:
                active.setdefault((e, r["device_id"]), set()).add(r["bin_index"])
    attack = u[u.family != D.BENIGN].groupby(["exp_id", "device_id"]).k.agg(set).to_dict()
    common = np.logical_and.reduce([u[f"{m}|binary|s0"].values >= 0 for m in load_config(m3.CONFIG)["models"]])
    for view, mask in (("all", np.ones(len(u), bool)), ("common", common)):
        for m in names:
            for s in (0, 1, 2):
                hit = mask & (u[f"{m}|multiclass|s{s}"].values == c)
                fp = u[hit & (u.family != CLS)]
                where = [place(k, active.get((e, d), set()), attack.get((e, d), set())) for e, d, k in zip(fp.exp_id, fp.device_id, fp.k)]
                tp = int((hit & (u.family == CLS)).sum())
                out["views"].setdefault(view, {}).setdefault(m, {})[f"s{s}"] = {
                    "true_positives": tp, "of": int((mask & (u.family == CLS)).sum()), "false_positives": len(fp), "precision": tp / hit.sum() if hit.any() else None,
                    "by_place": {p: where.count(p) for p in ("end_of_phase", "after_attack", "other")}, "by_device": fp.device_id.value_counts().to_dict(),
                    "true_class_of_false_positives": fp.family.value_counts().to_dict()}
    m3.write_json(S17 / "topic_errors.json", out)
    for view, ms in out["views"].items():
        print(view)
        for m, r in ms.items():
            print(f"  {m:13s}", " | ".join(f"tp {x['true_positives']}/{x['of']} fp {x['false_positives']:3d} {tuple(x['by_place'].values())} {x['by_device']} {x['true_class_of_false_positives']}" for x in r.values()))


if __name__ == "__main__":
    main()
