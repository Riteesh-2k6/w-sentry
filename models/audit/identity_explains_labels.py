"""Does device identity alone explain the labels? (ADR-009 item 3, Decision 3.4)
python -m models.audit.identity_explains_labels --config experiments/configs/audit_identity.json

For each training split (and the pool of every registered labelled capture) fit a decision
tree on one-hot identity columns only (device_id, or ip_a + ip_b) and score it in-sample
against the labels. In-sample is the point: it measures how much of the labelling a pure
identity lookup reproduces. Near-perfect means the split cannot separate behaviour from identity.
Binary views also report the lookup's ROC-AUC. It decides nothing (the threshold is on macro-F1), but
macro-F1 of a majority lookup falls to the all-benign value once benign flows outnumber attack flows
on every identity, while ROC-AUC still shows how unevenly the attack rate differs between identities.
"""
import argparse
import json

import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score
from sklearn.preprocessing import OneHotEncoder
from sklearn.tree import DecisionTreeClassifier

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.common.results import write_results


def training_part(split_path, cfg):
    """Training rows of a split manifest; accepts the models/ format and Member 2's {"splits": ...} format."""
    spec = json.loads((REPO_ROOT / split_path).read_text())
    if "splits" in spec:
        tr = spec["splits"]["train"]
        entries = [{"exp_id": e} for e in tr["exp_ids"]]
        devices = tr.get("device_ids")
    else:
        entries, devices = D.load_split(REPO_ROOT / split_path)["train"], None
    d = cfg["data"]
    flows = {e: D.load_flows(e, REPO_ROOT / d["dataset_root"], d["lan_prefix"], d["label_slack_s"])
             for e in {x["exp_id"] for x in entries}}
    df = pd.concat([D.select_entry(flows[x["exp_id"]], x) for x in entries], ignore_index=True)
    return df[df.device_id.isin(devices)] if devices else df


def identity_scores(df, cols, y, seed=0):
    X = OneHotEncoder(handle_unknown="ignore").fit_transform(df[cols].astype(str))
    tree = DecisionTreeClassifier(random_state=seed).fit(X, y)
    pred = tree.predict(X)
    out = {"macro_f1": float(f1_score(y, pred, average="macro")), "accuracy": float(accuracy_score(y, pred)), "n": int(len(df))}
    if len(tree.classes_) == 2 and set(tree.classes_) == {0, 1}:
        out["roc_auc"] = float(roc_auc_score(y, tree.predict_proba(X)[:, 1]))
    return out


def run(cfg):
    d = cfg["data"]
    parts = {p: training_part(p, cfg) for p in cfg["splits"]}
    parts["pooled:" + ",".join(cfg["pooled"])] = pd.concat(
        [D.load_flows(e, REPO_ROOT / d["dataset_root"], d["lan_prefix"], d["label_slack_s"]) for e in cfg["pooled"]],
        ignore_index=True)
    out = {}
    for name, df in parts.items():
        rec = {"label_counts": {k: int(v) for k, v in df.label.value_counts().items()},
               "devices_by_label": {k: sorted(set(g.device_id)) for k, g in df.groupby("label")}}
        if df.label.nunique() < 2:
            rec["status"] = "single label class in training; identity cannot be tested here"
        else:
            # binary (attack vs benign) decides; the family label is context (one attacker sends every family)
            y = {"binary": (df.label != D.BENIGN).astype(int), "family": df.label}
            rec["views"] = {f"{v}/{t}": identity_scores(df, cols, y[t], cfg["seed"])
                            for v, cols in cfg["identity_views"].items() for t in y}
            rec["max_macro_f1"] = max(s["macro_f1"] for k, s in rec["views"].items() if k.endswith("/binary"))
            rec["identity_explains_labels"] = rec["max_macro_f1"] > cfg["max_identity_macro_f1"]
        out[name] = rec
    return out


def main(cfg):
    res = run(cfg)
    print(json.dumps(res, indent=2))
    data = {"split": {"training_parts": list(res)}, "features": [], "labels": [], "window": None, "splits": {}}
    print("wrote", write_results(cfg, data, "identity", res, extra={"threshold": cfg["max_identity_macro_f1"]}))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    main(load_config(ap.parse_args().config))
