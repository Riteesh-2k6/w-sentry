"""M3 classical baselines on the identity_phase3b splits (protocol: experiments/configs/m3_baselines_protocol.md).
python -m models.baselines.m3 --config experiments/configs/m3_baselines.json
One result folder per run under experiments/results/E-M3-BASE-*/, plus summary.json / summary.csv and verdicts.json."""
import argparse
import csv
import json

import numpy as np
import pandas as pd
from sklearn.metrics import recall_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from models.audit.identity import check_features, load_schema
from models.baselines.train import make, xy
from models.common import data as D
from models.common.config import REPO_ROOT, load_config as load, set_seed
from models.common.metrics import compute_metrics
from models.common.results import write_results

ARP = 2054
PLUG = "smart-plug-01"
_FLOWS = {}


def use_schema(version):
    """The shared loader reads 0.1.0; the phase3b splits are 0.2.0 (adds icmp_type, icmp_code)."""
    D.SCHEMA = load_schema(version)
    D.FEATURES = [f["name"] for f in D.SCHEMA["fields"] if f["role"] == "feature"]


def prepare_identity(cfg, split_path, exclude=()):
    """models.common.data.prepare for the builder split format ({"splits": {name: {exp_ids, device_ids}}})."""
    use_schema(cfg["schema_version"])
    d = cfg["data"]
    spec = json.loads((REPO_ROOT / split_path).read_text())
    parts = {}
    for name, s in spec["splits"].items():
        for e in s["exp_ids"]:
            if e not in _FLOWS:
                _FLOWS[e] = D.load_flows(e, REPO_ROOT / d["dataset_root"], d["lan_prefix"], d["label_slack_s"])
        df = pd.concat([_FLOWS[e] for e in s["exp_ids"]], ignore_index=True)
        parts[name] = df[df.device_id.isin(s["device_ids"])].reset_index(drop=True) if s["device_ids"] else df
    feats = check_features([f for f in D.FEATURES if f not in exclude], D.SCHEMA)
    scaler = StandardScaler().fit(parts["train"][feats].values.astype(np.float64))  # train only
    labels = [D.BENIGN] + sorted({l for df in parts.values() for l in df.label} - {D.BENIGN})
    out = {"features": feats, "labels": labels, "split": spec, "schema_version": D.SCHEMA["version"],
           "window": {"n": d["window_n"], "stride": d["window_stride"]}, "splits": {}}
    for name, df in parts.items():
        F = scaler.transform(df[feats].values.astype(np.float64)).astype(np.float32)
        X, y, dev, exp, fids = D.build_windows(df, F, d["window_n"], d["window_stride"], d["pad_short"], d["label_mode"])
        proto = dict(zip(zip(df.exp_id, df.flow_id), df.proto))
        out["splits"][name] = {
            "flows": df, "F": F, "flow_y": np.array([labels.index(l) for l in df.label]),
            "flow_bin": (df.label.values != D.BENIGN).astype(int),
            "X": X, "y": np.array([labels.index(l) for l in y], int), "bin": (y != D.BENIGN).astype(int), "exp": exp,
            "meta": {  # per row of each representation; a window takes its last flow's family and protocol
                "flow": {"exp": df.exp_id.values, "dev": df.device_id.values, "family": df.label.values,
                         "arp": df.proto.values == ARP},
                "window": {"exp": exp, "dev": dev, "family": y,
                           "arp": np.array([proto[e, f[-1]] == ARP for e, f in zip(exp, fids)], bool)}},
            "counts": {"flows": {k: int(v) for k, v in df.label.value_counts().items()},
                       "windows": {str(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))}},
        }
    return out


def score(y, full, names, family, arp):
    """compute_metrics plus support-aware macro-F1, per-class recall, benign FPR and the per-family view."""
    binary = names == ["benign", "attack"]
    pred = full.argmax(1)
    m = compute_metrics(y, pred, full[:, 1] if binary else full, names)
    present = [k for k in range(len(names)) if (y == k).any()]
    m["macro_f1_present"] = float(np.mean([m["per_class_f1"][names[k]] for k in present]))
    rec = recall_score(y, pred, labels=list(range(len(names))), average=None, zero_division=0)
    m["per_class_recall"] = {names[k]: float(rec[k]) for k in present}
    ben = family == D.BENIGN
    m["benign_fpr"] = float((pred[ben] != 0).mean()) if ben.any() else None
    m["benign_arp"] = {"n": int((ben & arp).sum()), "fpr": float((pred[ben & arp] != 0).mean()) if (ben & arp).any() else None}
    # share predicted as any attack per true family (the unseen-family number; benign = its FPR)
    m["predicted_attack_by_family"] = {f: {"n": int((family == f).sum()), "rate": float((pred[family == f] != 0).mean())}
                                       for f in sorted(set(family))}
    if not binary and len(present) > 1:  # sklearn refuses multi-class ROC-AUC with absent classes
        m["roc_auc"] = float(np.mean([roc_auc_score(y == k, full[:, k]) for k in present]))
    return m


def evaluate(clf, split, repr_, task, names, test_ids):
    X, y, _ = xy(split, repr_, task)
    full = np.zeros((len(X), len(names)))
    full[:, list(clf.classes_)] = clf.predict_proba(X)
    meta = split["meta"][repr_]
    at = lambda mask: score(y[mask], full[mask], names, meta["family"][mask], meta["arp"][mask])
    m = at(np.ones(len(y), bool))
    by_exp = {e: at(meta["exp"] == e) for e in sorted(set(meta["exp"]))}
    m["by_exp"] = {e: {k: v[k] for k in ("n", "benign_fpr", "predicted_attack_by_family")} for e, v in by_exp.items()}
    plug = (meta["dev"] == PLUG) & np.isin(meta["exp"], test_ids)  # H2: the same flows for BASE-1 and BASE-2
    if plug.any():
        m["plug_in_capture_test"] = at(plug)
    return m


def run(cfg, data, exp_id, split_path, model, repr_, task, seed, folder, test_ids):
    names = ["benign", "attack"] if task == "binary" else data["labels"]
    set_seed(seed)
    clf = make(model, seed, cfg["params"][model])
    X, y, _ = xy(data["splits"]["train"], repr_, task)
    clf.fit(X, y)
    metrics = {s: evaluate(clf, data["splits"][s], repr_, task, names, test_ids) for s in ("train", "val", "test")}
    rcfg = {**cfg, "exp_id": exp_id, "seed": seed, "data": {**cfg["data"], "split": split_path}}
    write_results(rcfg, data, folder, metrics, extra={"representation": repr_, "task": task, "n_train": len(X)})
    return metrics


def flat(m):
    """Scalar metrics of one evaluation, for mean/std over seeds."""
    keys = ("macro_f1_present", "macro_f1", "benign_fpr", "pr_auc", "roc_auc", "ece", "brier")
    out = {k: m.get(k) for k in keys}
    out.update({f"recall/{c}": v for c, v in m["per_class_recall"].items()})
    out.update({f"f1/{c}": m["per_class_f1"][c] for c in m["per_class_recall"]})
    out.update({f"attack_rate/{f}": v["rate"] for f, v in m["predicted_attack_by_family"].items()})
    out["benign_arp_fpr"] = m["benign_arp"]["fpr"]
    if "plug_in_capture_test" in m:
        out.update({f"plug/{k}": m["plug_in_capture_test"].get(k) for k in ("macro_f1_present", "benign_fpr")})
    return out


def aggregate(runs):
    """[metrics per seed] -> {split: {metric: {mean, std, values}}}."""
    out = {}
    for split in runs[0]:
        rows = [flat(r[split]) for r in runs]
        out[split] = {}
        for k in rows[0]:
            v = [row[k] for row in rows if row.get(k) is not None]
            out[split][k] = {"mean": float(np.mean(v)), "std": float(np.std(v)), "values": v} if v else None
    return out


def dump_summary(exp_id, summary):
    out = REPO_ROOT / "experiments/results" / exp_id
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    with open(out / "summary.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["run", "split", "metric", "mean", "std", "seeds"])
        for key, splits in summary.items():
            for split, ms in splits.items():
                w.writerows([key, split, k, f"{v['mean']:.4f}", f"{v['std']:.4f}", len(v["values"])]
                            for k, v in ms.items() if v)


def verdicts(cfg, main, ablation, ids):
    c, one, two, three = cfg["criteria"], *(ids)
    mean = lambda exp, model, task, key, split="test": main[exp][f"{model}_flow/{task}"][split][key]["mean"]
    out = {}
    for m in ("rf", "lgbm", "logreg"):
        b1, mc = mean(one, m, "binary", "macro_f1_present"), mean(one, m, "multiclass", "macro_f1_present")
        drop = mean(one, m, "binary", "plug/macro_f1_present") - mean(two, m, "binary", "plug/macro_f1_present")
        rec = mean(three, m, "binary", "attack_rate/flood_tcp")
        deltas = {f"{t}/{arm}": ablation[f"{one}/{arm}/{m}_flow/{t}"]["test"]["macro_f1_present"]["mean"]
                  - mean(one, m, t, "macro_f1_present") for arm in cfg["ablation"]["arms"] for t in cfg["tasks"]}
        out[m] = {"H1": {"binary": b1, "multiclass": mc,
                         "holds": b1 >= c["h1_binary_macro_f1"] and mc >= c["h1_multiclass_macro_f1"]},
                  "H2": {"drop": drop, "holds": drop >= c["h2_min_drop"]},
                  "H3": {"recall": rec, "holds": rec >= c["h3_min_recall"]},
                  "H4": {"delta": deltas, "holds": all(abs(deltas[f"{t}/no_ident"]) < c["h4_max_abs_delta"]
                                                       for t in cfg["tasks"])}}
    out["decision"] = {h: out["rf"][h]["holds"] and out["lgbm"][h]["holds"] for h in ("H1", "H2", "H3", "H4")}
    val = {m: mean(one, m, "binary", "macro_f1_present", "val") for m in ("lgbm", "rf", "logreg")}
    out["best_per_flow_by_val"] = {"model": max(val, key=val.get), "val": val}
    return out


def main(cfg):
    ids = list(cfg["splits"])
    test_ids = json.loads((REPO_ROOT / cfg["splits"][ids[0]]).read_text())["splits"]["test"]["exp_ids"]
    summaries, ablation = {}, {}
    for exp_id, split_path in cfg["splits"].items():
        data = prepare_identity(cfg, split_path)
        print(exp_id, {k: v["counts"] for k, v in data["splits"].items()})
        summaries[exp_id] = {}
        for model in cfg["models"]:
            for repr_ in cfg["representations"]:
                for task in cfg["tasks"]:
                    key = f"{model}_{repr_}/{task}"
                    runs = [run(cfg, data, exp_id, split_path, model, repr_, task, s, f"{key}/seed{s}", test_ids)
                            for s in cfg["seeds"]]
                    summaries[exp_id][key] = aggregate(runs)
                    print(exp_id, key, summaries[exp_id][key]["test"]["macro_f1_present"], flush=True)
        dump_summary(exp_id, summaries[exp_id])
        ab = cfg["ablation"]
        for arm, drop in ab["arms"].items():
            data = prepare_identity(cfg, split_path, drop)
            for model in cfg["models"]:
                for task in cfg["tasks"]:
                    key = f"{exp_id}/{arm}/{model}_{ab['representation']}/{task}"
                    runs = [run(cfg, data, ab["exp_id"], split_path, model, ab["representation"], task, s,
                                f"{key}/seed{s}", test_ids) for s in cfg["seeds"]]
                    ablation[key] = aggregate(runs)
                    print(key, ablation[key]["test"]["macro_f1_present"], flush=True)
    dump_summary(cfg["ablation"]["exp_id"], ablation)
    v = verdicts(cfg, summaries, ablation, ids)
    (REPO_ROOT / "experiments/results" / cfg["ablation"]["exp_id"] / "verdicts.json").write_text(json.dumps(v, indent=2))
    print(json.dumps(v, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    main(load(ap.parse_args().config))
