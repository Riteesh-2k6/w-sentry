"""DAE shortcut audit (ADR-009 item 4, Decision 2): behaviour or device/protocol identity?
python -m models.audit.dae_shortcut_audit --config experiments/configs/audit_dae_shortcut.json

For each representation (flow, 8-flow window) and feature condition (full; proto and
dst_port_category removed; each categorical feature removed alone) it trains the E-SMOKE-2
DAE on benign flows of the folds in the split manifest, three seeds each, and records
attack ROC-AUC / PR-AUC / macro-F1, benign FPR per device, score quantiles per label and
per-feature errors. Device-held-out folds measure false positives on a device the model
never saw. Writes experiments/results/<exp_id>/<repr>/<condition>/ and summary.json + CSVs.
"""
import argparse
import csv
import json

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.preprocessing import StandardScaler

from models.audit.identity import CATEGORICAL_IDENTITY_RISK, check_features, load_schema
from models.autoencoder.train import evaluate, fit, scores
from models.common import data as D
from models.common.config import REPO_ROOT, load_config, set_seed
from models.common.results import write_results

QS = [0.0, 0.05, 0.25, 0.5, 0.75, 0.95, 1.0]
KEYS = ("roc_auc", "pr_auc", "macro_f1", "benign_fpr", "attack_recall")


def select(flows, spec, captures):
    df = flows[flows.exp_id.isin([captures[e] for e in spec["exp_ids"]])]
    keep = df.device_id.isin(spec["devices"]).to_numpy(copy=True) if "devices" in spec else np.ones(len(df), bool)
    if spec.get("exclude_devices"):
        keep &= ~df.device_id.isin(spec["exclude_devices"]).values
    if spec.get("plus_attack_flows"):
        keep |= (df.label != D.BENIGN).values
    return df[keep].reset_index(drop=True)


def windows(df, scaler, cols, rep):
    F = scaler.transform(df[D.FEATURES].values.astype(np.float64)).astype(np.float32)
    X, y, dev, exp, _ = D.build_windows(df, F, rep["window_n"], rep["window_stride"], True, "last")
    return {"X": np.ascontiguousarray(X[..., cols]), "bin": (y != D.BENIGN).astype(int), "label": y, "dev": dev, "exp": exp}


_FITS = {}  # folds that share a training spec share the fit (fit is deterministic given the seed)


def run_fold(flows, fold, captures, feats, rep, cfg, seed):
    tr = select(flows, fold["train"], captures)
    tr = tr[tr.label == D.BENIGN].reset_index(drop=True)  # anomaly detector: benign only
    te = select(flows, fold["test"], captures)
    scaler = StandardScaler().fit(tr[D.FEATURES].values.astype(np.float64))  # train benign only
    cols = [D.FEATURES.index(f) for f in feats]  # per-column scaling, so slicing after scaling = scaling the subset
    Wtr, Wte = windows(tr, scaler, cols, rep), windows(te, scaler, cols, rep)
    key = json.dumps([fold["train"], feats, rep, seed], sort_keys=True)
    if key not in _FITS:
        set_seed(seed)
        _FITS[key] = fit(Wtr["X"], cfg["model"], cfg["train"], seed)[0]
    model = _FITS[key]
    thr = float(np.quantile(scores(model, Wtr["X"])[0], cfg["model"]["threshold_quantile"]))
    m = evaluate(model, Wte, thr, feats)
    s = scores(model, Wte["X"])[0]
    pred, ben = s > thr, Wte["bin"] == 0
    m.update(n_train_benign_windows=len(Wtr["X"]), train_devices=sorted(set(tr.device_id)),
             benign_fpr=float(pred[ben].mean()) if ben.any() else None,
             attack_recall=float(pred[~ben].mean()) if (~ben).any() else None,
             fpr_by_device={d: {"fpr": float(pred[ben & (Wte["dev"] == d)].mean()), "n": int((ben & (Wte["dev"] == d)).sum())}
                            for d in sorted(set(Wte["dev"][ben]))},
             score_quantiles={lab: {"n": int((Wte["label"] == lab).sum()), "q": dict(zip(map(str, QS), np.quantile(s[Wte["label"] == lab], QS).round(5).tolist()))}
                              for lab in sorted(set(Wte["label"]))})
    m.pop("by_exp", None)
    return m


def run_seed(flows, fset, captures, feats, rep, cfg, seed, single_thread):
    """Every fold of one (representation, condition, seed); one unit of work for --jobs."""
    if single_thread:  # small MLP batches: one torch thread per process is faster than many
        import torch
        torch.set_num_threads(1)
    return {f: run_fold(flows, fold, captures, feats, rep, cfg, seed) for f, fold in fset.items()}


def stat(vals):
    v = [x for x in vals if x is not None]
    return {"mean": float(np.mean(v)), "std": float(np.std(v)), "values": v} if v else None


def main(cfg, jobs=1):
    split = json.loads((REPO_ROOT / cfg["data"]["split"]).read_text())
    captures, folds = split["captures"], split["folds"]
    d = cfg["data"]
    flows = pd.concat([D.load_flows(e, REPO_ROOT / d["dataset_root"], d["lan_prefix"], d["label_slack_s"]) for e in captures.values()],
                      ignore_index=True)
    check_features(D.FEATURES, load_schema(D.SCHEMA["version"]))
    conds = {"full": [], "no_proto_port": list(CATEGORICAL_IDENTITY_RISK), **{f"no_{c}": [c] for c in cfg["categorical"]}}
    feats_of = {c: [f for f in D.FEATURES if f not in drop] for c, drop in conds.items()}
    fset_of = {c: {k: v for k, v in folds.items() if k.startswith("loco_") or c in cfg["device_heldout_conditions"]} for c in conds}
    units = [(r, c, s) for r in cfg["representations"] for c in conds for s in cfg["seeds"]]
    done = dict(zip(units, Parallel(n_jobs=jobs)(delayed(run_seed)(
        flows, fset_of[c], captures, feats_of[c], cfg["representations"][r], cfg, s, jobs > 1) for r, c, s in units)))
    summary, quant_rows, dev_rows = {}, [], []
    for rname, rep in cfg["representations"].items():
        for cname, drop in conds.items():
            feats, fset = feats_of[cname], fset_of[cname]
            runs = {f: {str(s): done[rname, cname, s][f] for s in cfg["seeds"]} for f in fset}
            summ = {f: {k: stat([r[k] for r in rs.values() if k in r]) for k in KEYS} for f, rs in runs.items()}
            for f, rs in runs.items():
                for dev in rs[str(cfg["seeds"][0])]["fpr_by_device"]:
                    summ[f].setdefault("fpr_by_device", {})[dev] = stat([r["fpr_by_device"][dev]["fpr"] for r in rs.values()])
                    dev_rows.append([rname, cname, f, dev, rs[str(cfg["seeds"][0])]["fpr_by_device"][dev]["n"], summ[f]["fpr_by_device"][dev]["mean"],
                                     summ[f]["fpr_by_device"][dev]["std"]])
                if cname == "full":
                    for seed, r in rs.items():
                        for lab, q in r["score_quantiles"].items():
                            quant_rows.append([rname, f, seed, lab, q["n"], r["score"]["threshold"]] + list(q["q"].values()))
            summary.setdefault(rname, {})[cname] = summ
            data = {"split": split, "features": feats, "labels": ["benign", "attack"], "window": rep,
                    "splits": {f: {"counts": {k: int(v) for k, v in select(flows, fold["test"], captures).label.value_counts().items()}}
                               for f, fold in fset.items()}}
            rcfg = {**cfg, "seed": cfg["seeds"]}
            write_results(rcfg, data, f"{rname}/{cname}", {"summary": summ, "runs": runs}, extra={"dropped_features": drop})
            print(rname, cname, {f: {k: round(v["mean"], 3) for k, v in s.items() if v and k in ("roc_auc", "benign_fpr")} for f, s in summ.items()})
    verdict = decide(summary, cfg)
    out = REPO_ROOT / "experiments/results" / cfg["exp_id"]
    (out / "summary.json").write_text(json.dumps({"verdict": verdict, "summary": summary}, indent=2))
    with open(out / "score_quantiles.csv", "w", newline="") as fh:
        csv.writer(fh).writerows([["repr", "fold", "seed", "label", "n", "threshold"] + [f"q{q}" for q in QS]] + quant_rows)
    with open(out / "fpr_by_device.csv", "w", newline="") as fh:
        csv.writer(fh).writerows([["repr", "condition", "fold", "device", "n_benign_windows", "fpr_mean", "fpr_std"]] + dev_rows)
    print(json.dumps(verdict, indent=2))


def decide(summary, cfg):
    """Apply the pre-registered criteria in the config, per representation."""
    c, out = cfg["criteria"], {}
    for rname, s in summary.items():
        attack_folds = [f for f in s["full"] if f.startswith("loco_") and s["full"][f]["roc_auc"]]
        drops = {f: s["full"][f]["roc_auc"]["mean"] - s["no_proto_port"][f]["roc_auc"]["mean"] for f in attack_folds}
        ablation_drops = {cn: {f: round(s["full"][f]["roc_auc"]["mean"] - s[cn][f]["roc_auc"]["mean"], 4) for f in attack_folds}
                          for cn in s if cn != "full"}
        gaps = {}
        for f in s["full"]:
            if f.startswith("dho_"):
                dev = f[4:]
                seen = [s["full"][g]["fpr_by_device"][dev]["mean"] for g in s["full"] if g.startswith("loco_") and dev in s["full"][g].get("fpr_by_device", {})]
                gaps[dev] = {"heldout_fpr": s["full"][f]["fpr_by_device"][dev]["mean"], "seen_fpr": float(np.mean(seen)),
                             "gap": s["full"][f]["fpr_by_device"][dev]["mean"] - float(np.mean(seen))}
        mean_gap = float(np.mean([g["gap"] for g in gaps.values()]))
        auc_ok = all(v <= c["max_roc_auc_drop_without_proto_port"] for v in drops.values())
        gap_ok = mean_gap <= c["max_fpr_gap_heldout_vs_seen_device"]
        out[rname] = {"roc_auc_full": {f: s["full"][f]["roc_auc"]["mean"] for f in attack_folds},
                      "roc_auc_drop_without_proto_port": drops, "roc_auc_drop_per_ablation": ablation_drops,
                      "device_heldout_fpr": gaps, "mean_fpr_gap": mean_gap,
                      "proto_port_criterion_met": auc_ok, "device_criterion_met": gap_ok,
                      "learned": "behaviour (by the pre-registered criteria)" if auc_ok and gap_ok else "identity (at least one criterion failed)"}
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--jobs", type=int, default=1, help="processes, each with one torch thread; 1 = as E-AUDIT-2 ran")
    a = ap.parse_args()
    main(load_config(a.config), a.jobs)
