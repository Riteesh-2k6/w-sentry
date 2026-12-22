"""M3 evaluation driver for the TCN (protocol: experiments/configs/m3_tcn_protocol.md).

python -m models.tcn.m3 --config experiments/configs/m3_tcn_<n>.json [--variant NAME]   train every run
python -m models.tcn.m3 --config ... --summary                                          aggregate from files only

A config lists variants (overrides of its "data" block), tasks and seeds; each run goes through
models/tcn/train.py and models/common/results.py into experiments/results/<exp_id>/<variant>_<task>_s<seed>/.

The flow path lives here because models/common/data.prepare() reads the older split format and the
0.1.0 feature list only; labels, windows and device attribution are its own functions (load_flows,
build_windows), so rows match the E-AUDIT-7 audit.
"""
import argparse
import copy
import json
import re
from collections import defaultdict
from types import SimpleNamespace

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from models.audit import identity
from models.common import data as D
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


def check_disjoint(pairs):
    """{split: [(exp_id, device_id)]}: a pair spans its whole capture, so it may appear in one split only (ADR-004)."""
    where = defaultdict(set)
    for name, items in pairs.items():
        for it in items:
            where[tuple(it)].add(name)
    bad = {k: sorted(v) for k, v in where.items() if len(v) > 1}
    if bad:
        raise ValueError(f"(capture, device) in more than one split: {bad}")


def drop_features(data, names):
    """Remove columns after scaling; scaling is per column, so this equals never having had them."""
    if set(names) - set(data["features"]):
        raise ValueError(f"not in the feature matrix: {sorted(set(names) - set(data['features']))}")
    keep = [i for i, f in enumerate(data["features"]) if f not in names]
    k_sc = [i for i in keep if i < len(data["scaler"].mean_)]  # the trailing mask channel is not scaled
    return {**data, "features": [data["features"][i] for i in keep],
            "scaler": SimpleNamespace(mean_=data["scaler"].mean_[k_sc], scale_=data["scaler"].scale_[k_sc]),
            "splits": {n: {**s, "X": np.ascontiguousarray(s["X"][..., keep])} for n, s in data["splits"].items()}}


def prepare_flows(cfg):
    """Eight-flow windows for a builder-format split (exp_ids + device_ids), same contract as D.prepare()."""
    d = cfg["data"]
    feats, schema = feature_list({k: v for k, v in d.items() if k != "exclude_features"})
    split = json.loads((REPO_ROOT / d["split"]).read_text())
    parts = {}
    for name in ("train", "val", "test"):
        spec = split["splits"][name]
        df = pd.concat([D.load_flows(e) for e in spec["exp_ids"]], ignore_index=True)
        parts[name] = df[df.device_id.isin(spec["device_ids"])].reset_index(drop=True) if spec["device_ids"] else df
    check_disjoint({n: set(zip(df.exp_id, df.device_id)) for n, df in parts.items()})
    if any(df[feats].isna().any().any() for df in parts.values()):
        raise ValueError("NaN in the feature matrix")
    scaler = StandardScaler().fit(parts["train"][feats].values.astype(np.float64))
    labels = [D.BENIGN] + sorted(set().union(*(set(df.label) for df in parts.values())) - {D.BENIGN})
    devices = {v: i + 1 for i, v in enumerate(sorted(set(parts["train"].device_id)))}
    out = {"features": feats, "labels": labels, "devices": devices, "scaler": scaler, "split": split,
           "window": {"n": d["window_n"], "stride": d["window_stride"], "unit": "flows"},
           "schema_version": f"flow {schema['version']}", "splits": {}}
    for name, df in parts.items():
        F = scaler.transform(df[feats].values.astype(np.float64)).astype(np.float32)
        X, y, dev, exp, fids = D.build_windows(df, F, d["window_n"], d["window_stride"], True, d["label_mode"])
        out["splits"][name] = {
            "X": X, "y": np.array([labels.index(v) for v in y], int), "bin": (y != D.BENIGN).astype(int),
            "dev": np.array([devices.get(v, 0) for v in dev], int), "exp": exp, "device": dev,
            "counts": {"flows": {k: int(v) for k, v in df.label.value_counts().items()},
                       "windows": {str(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))}}}
    return out


def prepare(cfg):
    d = cfg["data"]
    want, _ = feature_list(d)
    if d["representation"] == "timebins":
        data = D.prepare(cfg)  # timebins.build() refuses a (capture, device) pair in two splits
        names = {i: v for v, i in data["devices"].items()}
        for s in data["splits"].values():
            s["device"] = np.array([names.get(i, "unseen") for i in s["dev"]])
        want = want + ["active"]
    else:
        data = prepare_flows(cfg)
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
            for part in ("test", "val", "train"):
                ms = [r["metrics"][part] for r in recs]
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
            t = g["test"]
            print(k, {m: re.sub(r"0\.", ".", f"{t[m]['mean']:.3f}±{t[m]['std']:.3f}") for m in SCALARS if t[m]})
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
