"""Port-variation pilot (E-PORT-1/2/3; ADR-009; approved decision 4): does a per-flow detector learn
the attack port rather than the attack behaviour?

    python -m models.audit.port_variation --config experiments/configs/port_variation.json

Captures (testbed/orchestration/make_port_variation.py): per seed s, one flood_tcp capture per
attack port; only the port differs. For each held-out seed s (capture-level, ADR-004; never a
split inside a capture):
  train = captures of the OTHER seeds whose attack port is in the condition's port set
          (fixed: {1883}; multi: port set A), test = every capture of seed s,
  model seed = s. Feature sets: all role-"feature" columns, and the same minus every
  port-derived column (E-PORT-3). Writes experiments/splits/port_<cond>_s<seed>.json, per-run
  results through models/common/results.py, and summary.json / summary.csv per experiment.
"""
import argparse
import json
from collections import defaultdict

import numpy as np

from models.audit.identity import check_features, load_schema
from models.baselines.train import make
from models.common.config import REPO_ROOT, set_seed
from models.common.data import SCHEMA, prepare
from models.common.metrics import compute_metrics
from models.common.results import write_results


def rates(y, pred):
    """attack recall, benign recall, false-positive rate on benign, counts."""
    y, pred = np.asarray(y), np.asarray(pred)
    a, b = y == 1, y == 0
    return {"attack_recall": float(pred[a].mean()) if a.any() else None,
            "benign_recall": float(1 - pred[b].mean()) if b.any() else None,
            "fpr": float(pred[b].mean()) if b.any() else None, "n_attack": int(a.sum()), "n_benign": int(b.sum())}


def group_metrics(y, pred, p, mask):
    if not mask.any():
        return None
    m = compute_metrics(y[mask], pred[mask], p[mask], ["benign", "attack"])
    return {"macro_f1": m["macro_f1"], **rates(y[mask], pred[mask])}


def split_lists(cfg, cond, seed):
    caps = cfg["captures"]
    train = [c["exp_id"] for c in caps if c["seed"] != seed and c["attack_port"] in cfg["conditions"][cond]]
    test = [c["exp_id"] for c in caps if c["seed"] == seed]
    assert not set(train) & set(test)
    return train, test


def write_split(cfg, cond, seed):
    train, test = split_lists(cfg, cond, seed)
    spec = {"name": f"port_{cond}_s{seed}", "level": "capture (exp_id)",
            "note": (f"E-PORT {cond}: train on seeds != {seed} with attack port in {cfg['conditions'][cond]}; "
                     f"test on every capture of seed {seed}. No capture is split."),
            "schema_version": SCHEMA["version"], "train": train, "val": [], "test": test}
    path = REPO_ROOT / "experiments/splits" / f"port_{cond}_s{seed}.json"
    path.write_bytes((json.dumps(spec, indent=2) + "\n").encode())
    return path.relative_to(REPO_ROOT).as_posix()


def run_one(cfg, cond, feat_set, model, seed):
    split = write_split(cfg, cond, seed)
    rc = {"exp_id": cfg["feature_sets"][feat_set]["exp_id"], "seed": seed, "status": cfg["status"], "note": cfg["note"],
          "data": {**cfg["data"], "split": split, "exclude_features": cfg["feature_sets"][feat_set]["exclude"]},
          "model": {"family": "baselines", "task": "binary", "models": [model], "representations": ["flow"],
                    "params": cfg["params"]}}
    set_seed(seed)
    data = prepare(rc)
    check_features(data["features"], load_schema(SCHEMA["version"]))
    assert not set(rc["data"]["exclude_features"]) & set(data["features"])
    tr, te = data["splits"]["train"], data["splits"]["test"]
    clf = make(model, seed, cfg["params"].get(model, {}))
    clf.fit(tr["F"], tr["flow_bin"])
    p = clf.predict_proba(te["F"])[:, list(clf.classes_).index(1)]
    pred = (p >= 0.5).astype(int)
    y = te["flow_bin"]
    by_cap = {c["exp_id"]: c for c in cfg["captures"]}
    exp = te["flows"].exp_id.values
    port = np.array([by_cap[e]["attack_port"] for e in exp])
    alt = np.array([by_cap[e]["benign_ports"] == "alternate" for e in exp])
    familiar = np.isin(port, cfg["conditions"][cond])
    m = compute_metrics(y, pred, p, ["benign", "attack"])
    res = {"test": {**m, **rates(y, pred)},
           "familiar_port": group_metrics(y, pred, p, familiar), "unseen_port": group_metrics(y, pred, p, ~familiar),
           "port_set_B": group_metrics(y, pred, p, np.isin(port, cfg["port_set_B"])),
           "by_attack_port": {str(q): group_metrics(y, pred, p, port == q) for q in sorted(set(port))},
           "benign_standard_ports": rates(y[~alt & (y == 0)], pred[~alt & (y == 0)]),
           "benign_alternate_ports": rates(y[alt & (y == 0)], pred[alt & (y == 0)]),
           "train_counts": {str(k): int(v) for k, v in zip(*np.unique(tr["flow_bin"], return_counts=True))}}
    write_results(rc, data, f"{cond}_{feat_set}/{model}_s{seed}", res, None,
                  {"condition": cond, "feature_set": feat_set, "train_ports": cfg["conditions"][cond]})
    return res


def summarise(rows):
    """mean and std over seeds of the headline numbers, per (condition, feature set, model)."""
    keys = [("macro_f1", "test", "macro_f1"), ("attack_recall", "test", "attack_recall"), ("fpr", "test", "fpr"),
            ("familiar_attack_recall", "familiar_port", "attack_recall"), ("unseen_attack_recall", "unseen_port", "attack_recall"),
            ("familiar_macro_f1", "familiar_port", "macro_f1"), ("unseen_macro_f1", "unseen_port", "macro_f1"),
            ("B_attack_recall", "port_set_B", "attack_recall"), ("B_macro_f1", "port_set_B", "macro_f1"),
            ("fpr_benign_standard", "benign_standard_ports", "fpr"), ("fpr_benign_alternate", "benign_alternate_ports", "fpr")]
    agg = defaultdict(lambda: defaultdict(list))
    for (cond, fs, model, seed), r in rows.items():
        for name, part, k in keys:
            v = (r.get(part) or {}).get(k)
            if v is not None:
                agg[(cond, fs, model)][name].append(v)
    return [{"condition": c, "feature_set": f, "model": m, "seeds": len(v["macro_f1"]),
             **{f"{k}_mean": round(float(np.mean(x)), 4) for k, x in v.items()},
             **{f"{k}_std": round(float(np.std(x)), 4) for k, x in v.items()},
             **{f"{k}_min": round(float(np.min(x)), 4) for k, x in v.items()}}
            for (c, f, m), v in sorted(agg.items())]


def main(cfg):
    rows = {}
    for fs in cfg["feature_sets"]:
        for cond in cfg["conditions"]:
            for model in cfg["models"]:
                for seed in cfg["seeds"]:
                    r = rows[(cond, fs, model, seed)] = run_one(cfg, cond, fs, model, seed)
                    print(f"{fs:8s} {cond:6s} {model:6s} s{seed}: macroF1={r['test']['macro_f1']:.3f} "
                          f"att_rec fam={r['familiar_port']['attack_recall']} unseen={(r['unseen_port'] or {}).get('attack_recall')} "
                          f"fpr={r['test']['fpr']:.3f} (std {r['benign_standard_ports']['fpr']}, alt {r['benign_alternate_ports']['fpr']})")
    summary = summarise(rows)
    for exp_id in sorted({v["exp_id"] for v in cfg["feature_sets"].values()}) + ["E-PORT-2"]:
        out = REPO_ROOT / "experiments/results" / exp_id
        out.mkdir(parents=True, exist_ok=True)
        fsets = [f for f, v in cfg["feature_sets"].items() if v["exp_id"] == exp_id] or list(cfg["feature_sets"])
        part = [s for s in summary if s["feature_set"] in fsets]
        (out / "summary.json").write_text(json.dumps({"config": cfg["_config_path"], "rows": part}, indent=2))
        cols = list(part[0])
        (out / "summary.csv").write_text("\n".join([",".join(cols)] + [",".join(str(s.get(c, "")) for c in cols) for s in part]) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    c = json.loads((REPO_ROOT / a.config).read_text())
    c["_config_path"] = a.config
    main(c)
