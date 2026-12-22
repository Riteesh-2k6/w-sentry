"""M3 evaluation driver for the TCN (protocol: experiments/configs/m3_tcn_protocol.md).

python -m models.tcn.m3 --config experiments/configs/m3_tcn_<n>.json [--variant NAME]   train every run
python -m models.tcn.m3 --config ... --summary                                          aggregate from files only

A config lists variants (overrides of its "data" block), tasks and seeds; each run goes through
models/tcn/train.py and models/common/results.py into experiments/results/<exp_id>/<variant>_<task>_s<seed>/.

"""
import argparse
import copy
import json
import re
from collections import defaultdict
from types import SimpleNamespace

import numpy as np

from models.audit import identity
from models.common import data as D
from models.common.data import check_disjoint  # noqa: F401  (ADR-004 guard, kept importable from here)
from models.common.config import REPO_ROOT, load_config
from models.tcn import train


def feature_list(d):
    """Feature-role columns of the representation's schema minus exclude_features, and that schema."""
    if d.get("representation") == "timebins":
        schema = json.loads((REPO_ROOT / "feature-extractor/schema/timebin_schema_v0.1.0.json").read_text())
    else:
        schema = identity.load_schema(d["flow_schema"])
    feats = [f["name"] for f in schema["fields"] if f["role"] == "feature"]
    drop = d.get("exclude_features", [])
    if set(drop) - set(feats):
        raise ValueError(f"exclude_features not in schema {schema['version']}: {sorted(set(drop) - set(feats))}")
    return identity.check_features([f for f in feats if f not in drop], schema), schema


def drop_features(data, names):
    """Remove columns after scaling; scaling is per column, so this equals never having had them."""
    if set(names) - set(data["features"]):
        raise ValueError(f"not in the feature matrix: {sorted(set(names) - set(data['features']))}")
    keep = [i for i, f in enumerate(data["features"]) if f not in names]
    k_sc = [i for i in keep if i < len(data["scaler"].mean_)]  # the trailing mask channel is not scaled
    return {**data, "features": [data["features"][i] for i in keep],
            "scaler": SimpleNamespace(mean_=data["scaler"].mean_[k_sc], scale_=data["scaler"].scale_[k_sc]),
            "splits": {n: {**s, "X": np.ascontiguousarray(s["X"][..., keep])} for n, s in data["splits"].items()}}


def prepare(cfg):
    """D.prepare, then the time-bin ablation (the loader drops flow features itself); asserts the feature list."""
    d = cfg["data"]
    want, _ = feature_list(d)
    data = D.prepare(cfg)
    if d["representation"] == "timebins":
        want = want + ["active"]
        if d.get("exclude_features"):
            data = drop_features(data, d["exclude_features"])
    assert data["features"] == want
    return data


def runs(cfg):
    for v in cfg["variants"]:
        base = {k: x for k, x in copy.deepcopy(cfg).items() if k not in ("variants", "tasks", "seeds")}
        base["data"].update(v.get("data", {}))
        for task in cfg["tasks"]:
            for seed in cfg["seeds"]:
                c = copy.deepcopy(base)
                c["model"]["task"], c["seed"] = task, seed
                yield v["name"], f"{v['name']}_{task}_s{seed}", c


SCALARS = ("macro_f1_present", "pr_auc", "roc_auc_present", "ece", "brier", "fpr_benign", "attack_recall_any", "ece_attack_windows")


def agg(vals):
    if any(v is None for v in vals):
        return None
    return {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0, "values": vals}


def summarise(cfg):
    out = {"exp_id": cfg["exp_id"], "std": "sample std over seeds (ddof 1); spread of training, not of the data", "groups": {}}
    for v in cfg["variants"]:
        for task in cfg["tasks"]:
            recs = [json.loads((REPO_ROOT / "experiments/results" / cfg["exp_id"] / f"{v['name']}_{task}_s{s}" / "metrics.json").read_text())
                    for s in cfg["seeds"]]
            g = {"schema_version": recs[0]["schema_version"], "n_features": len(recs[0]["data"]["features"]),
                 "git_commit": sorted({r["git_commit"] for r in recs}), "checkpoint_sha256": [r["checkpoint"]["sha256"] for r in recs],
                 "early_stopping_used": recs[0]["early_stopping_used"], "epochs_run": [r["epochs_run"] for r in recs]}
            if recs[0].get("best_epoch") is not None:
                g["best_epoch"] = [r["best_epoch"] for r in recs]
            for part in ("test", "val", "train"):
                ms = [r["metrics"][part] for r in recs]
                if not ms[0]["n"]:  # a pilot has no test part
                    continue
                p = {k: agg([m.get(k) for m in ms]) for k in SCALARS}
                p["support"] = ms[0]["support"]
                present = ms[0]["classes_present"]
                p["per_class_recall"] = {c: agg([m["per_class_recall"][c] for m in ms]) for c in present}
                p["per_class_f1"] = {c: agg([m["per_class_f1"][c] for m in ms]) for c in present}
                p["confusion_labels"] = ms[0]["confusion_matrix"]["labels"]
                p["confusion_per_seed"] = [json.dumps(m["confusion_matrix"]["rows_true_cols_pred"]) for m in ms]
                g[part] = p
            out["groups"][f"{v['name']}/{task}"] = g
    path = REPO_ROOT / "experiments/results" / cfg["exp_id"] / "summary.json"
    path.write_text(json.dumps(out, indent=1))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--variant")
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    cfg = load_config(a.config)
    if a.summary:
        for k, g in summarise(cfg)["groups"].items():
            t = g.get("test") or g["val"]
            print(k, "" if "test" in g else "(validation, no test part)", {m: re.sub(r"0\.", ".", f"{t[m]['mean']:.3f}±{t[m]['std']:.3f}") for m in SCALARS if t[m]})
        return
    cache, key = None, None
    for variant, name, c in runs(cfg):
        if a.variant and variant != a.variant:
            continue
        if key != variant:
            cache, key = prepare(c), variant
        train.main(c, cache, name)


if __name__ == "__main__":
    main()
