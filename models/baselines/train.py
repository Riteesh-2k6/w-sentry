"""Classical baselines on per-flow features and on window-aggregated features.
python -m models.baselines.train --config experiments/configs/<name>.json
Writes one result folder per (model, representation): experiments/results/<exp_id>/<model>_<repr>/."""
import argparse

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression

from models.common.config import load_config, set_seed
from models.common.data import describe, prepare, window_aggregate
from models.common.metrics import compute_metrics
from models.common.results import checkpoint_dir, write_results


def make(name, seed, params):
    if name == "rf":
        return RandomForestClassifier(random_state=seed, class_weight="balanced", **params)
    if name == "logreg":
        return LogisticRegression(random_state=seed, class_weight="balanced", max_iter=2000, **params)
    if name == "lgbm":
        from lightgbm import LGBMClassifier
        return LGBMClassifier(random_state=seed, class_weight="balanced", verbose=-1, **params)
    raise ValueError(name)


def xy(split, repr_, task):
    if repr_ == "flow":
        X, y, exp = split["F"], (split["flow_bin"] if task == "binary" else split["flow_y"]), split["flows"].exp_id.values
    else:
        X, y, exp = window_aggregate(split["X"]), (split["bin"] if task == "binary" else split["y"]), split["exp"]
    return X, y, exp


def evaluate(clf, split, repr_, task, names):
    X, y, exp = xy(split, repr_, task)
    if len(X) == 0:
        return {"n": 0}
    proba = clf.predict_proba(X)
    full = np.zeros((len(X), len(names)))
    full[:, list(clf.classes_)] = proba  # classes absent from train get probability 0
    p = full[:, 1] if task == "binary" else full
    pred = full.argmax(1)
    m = compute_metrics(y, pred, p, names)
    m["by_exp"] = {e: compute_metrics(y[exp == e], pred[exp == e], p[exp == e], names) for e in sorted(set(exp))}
    return m


def main(cfg):
    set_seed(cfg["seed"])
    data = prepare(cfg)
    print(describe(data))
    task = cfg["model"].get("task", "binary")
    names = ["benign", "attack"] if task == "binary" else data["labels"]
    for name in cfg["model"]["models"]:
        for repr_ in cfg["model"]["representations"]:
            clf = make(name, cfg["seed"], cfg["model"].get("params", {}).get(name, {}))
            X, y, _ = xy(data["splits"]["train"], repr_, task)
            clf.fit(X, y)
            ckpt = checkpoint_dir(cfg, "baselines") / f"{name}_{repr_}.joblib"
            joblib.dump(clf, ckpt)
            metrics = {s: evaluate(clf, data["splits"][s], repr_, task, names) for s in ("train", "val", "test")}
            path = write_results(cfg, data, f"{name}_{repr_}", metrics, ckpt, {"representation": repr_, "n_train": int(len(X))})
            t = metrics["test"]
            print(f"{name}/{repr_}: test macro_f1={t.get('macro_f1')} per_class_f1={t.get('per_class_f1')} pr_auc={t.get('pr_auc')} ece={t.get('ece')}  -> {path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    main(load_config(ap.parse_args().config))
