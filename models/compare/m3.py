"""Matched comparison of frozen models (E-M3-CMP-1, E-M3-CMP-2). Protocol: experiments/configs/m3_independent_protocol.md.

python -m models.compare.m3 train      fit the models of experiments/configs/m3_compare.json, write m3_frozen_models.json
python -m models.compare.m3 seed17     E-M3-CMP-1, exploratory
python -m models.compare.m3 campaign   E-M3-CMP-2, needs experiments/configs/m3_campaign_sets.json with all six sets

Every model gives one decision per (capture, device, 2 s interval); the unit list and its labels are timebins.py's 2 s rows.
"""
import argparse
import functools
import json
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.preprocessing import StandardScaler

from models.baselines.train import make
from models.common import data as D
from models.common.config import REPO_ROOT, load_config, set_seed
from models.common.results import checkpoint_dir, sha256, write_results
from models.tcn import h1a, train
from models.tcn.m3_verdicts import ms
from models.tcn.model import TCN

import timebins  # noqa: E402  (models.common.data puts feature-extractor/python on the path)

CONFIG = REPO_ROOT / "experiments/configs/m3_compare.json"
FROZEN = REPO_ROOT / "experiments/configs/m3_frozen_models.json"
SETS = REPO_ROOT / "experiments/configs/m3_campaign_sets.json"
RESULTS = REPO_ROOT / "experiments/results"
UNIT_S = 2.0
REGISTERED = "2026-12-22T12:38:45+00:00"  # commit d295fce
BOUNDS = {"A": (0.90, 0.80, 0.005), "B": (0.90, 0.80, 0.005), "C": (0.80, 0.70, 0.015)}  # binary, multi-class macro-F1; binary FPR
MARGIN = 0.02
VIEWS = ("common", "all")  # all: a unit without output counts as benign


# ---- units and decisions

@functools.lru_cache(maxsize=None)
def bins(exp_id, bin_s):
    return timebins.exp_bins(exp_id, bin_s)


def units(exp_ids):
    """The unit list: one row per (exp_id, device_id, k), family = truth. Same for every model."""
    rows = [(r["exp_id"], r["device_id"], r["bin_index"], r["attack_family"] if r["label"] else D.BENIGN) for e in exp_ids for r in bins(e, UNIT_S)[0]]
    return pd.DataFrame(rows, columns=["exp_id", "device_id", "k", "family"])


def decide(n_units, unit, order, P, rule="max"):
    """(outputs, K) probabilities -> (n_units, K), NaN where a unit has no output. unit < 0 is no unit.
    "max": output with the highest attack score, the later on a tie. "last": the latest output."""
    unit, order, P = np.asarray(unit), np.asarray(order), np.asarray(P, float)
    score = np.zeros(len(P)) if rule == "last" else (P[:, 1] if P.shape[1] == 2 else 1 - P[:, 0])
    ix = np.lexsort((order, score, unit))
    ix = ix[unit[ix] >= 0]
    out = np.full((n_units, P.shape[1]), np.nan)
    out[unit[ix]] = P[ix]  # numpy keeps the last write per index, i.e. the highest key
    return out


def classes(P):
    """Class per unit; -1 where there is no output."""
    c = (P[:, 1] >= 0.5).astype(int) if P.shape[1] == 2 else np.nan_to_num(P).argmax(1)
    return np.where(np.isnan(P[:, 0]), -1, c)


def inputs(data_cfg, family, scaler, exp_ids, u):
    """Model input matrix of these captures plus, per row, its unit (row number in u, -1 if none) and time order."""
    where = {key: i for i, key in enumerate(zip(u.exp_id, u.device_id, u.k))}
    Xs, unit, order = [], [], []
    for e in exp_ids:
        if data_cfg["representation"] == "timebins":
            b = data_cfg["bin_s"]
            X, _, _, dev, _, last = D.bin_windows(bins(e, float(b))[0], timebins.FEATURES, scaler, data_cfg["window_n"], 1)
            k, t = (last * b // UNIT_S).astype(int), last
            X = X if family == "tcn" else X.reshape(len(X), -1)
        else:
            df = D.load_flows(e, REPO_ROOT, device_rule="initiator")
            feats = D.feature_names(D.load_schema(data_cfg["flow_schema"]))
            X = scaler.transform(df[feats].values.astype(np.float64)).astype(np.float32)
            dev, t = df.device_id.values, df.end_ts.values
            if family == "tcn":
                X, _, dev, _, fids = D.build_windows(df, X, data_cfg["window_n"], 1)  # stride 1: every flow from the eighth ends a window
                end = dict(zip(df.flow_id, df.end_ts))
                t = np.array([end[f[-1]] for f in fids])
            info = bins(e, UNIT_S)[1]
            k = np.clip((t - info["first_packet_ts"]) // UNIT_S, 0, info["n_bins"] - 1).astype(int)
        Xs.append(X); order.append(t)
        unit.append(np.array([where.get((e, d, i), -1) for d, i in zip(dev, k)], int))
    return np.concatenate(Xs), np.concatenate(unit), np.concatenate(order)


# ---- models

def names(labels, task):
    return ["benign", "attack"] if task == "binary" else labels


class Frozen:
    """One checkpoint: predict(X) -> (n, K) probabilities, classes in `labels` order."""

    def __init__(self, path, task):
        tcn = str(path).endswith(".pt")
        c = torch.load(path, weights_only=True) if tcn else joblib.load(path)
        self.labels, self.task, self.features = c["labels"], task, c["features"]
        self.scaler = StandardScaler()
        self.scaler.mean_, self.scaler.scale_ = np.array(c["scaler_mean"]), np.array(c["scaler_scale"])
        self.scaler.n_features_in_ = len(self.scaler.mean_)
        if tcn:
            m = c["config"]["model"]
            self.net = TCN(len(self.features), m["channels"], m["kernel_size"], m["dropout"], 1 if task == "binary" else len(self.labels))
            self.net.load_state_dict(c["state_dict"])
            self.net.eval()
        else:
            self.clf = c["clf"]

    def predict(self, X):
        if hasattr(self, "net"):
            p, _ = train.predict(self.net, X, np.zeros(len(X), np.int64), self.task)
            return np.column_stack([1 - p, p]) if self.task == "binary" else p
        P = np.zeros((len(X), len(names(self.labels, self.task))))
        P[:, list(self.clf.classes_)] = self.clf.predict_proba(X)
        return P


def ckpt_path(cfg, model, task, seed):
    m = cfg["models"][model]
    if "checkpoints" in m:
        return REPO_ROOT / m["checkpoints"].format(task=task, seed=seed)
    fam = "tcn" if m["model"]["family"] == "tcn" else "baselines"
    return REPO_ROOT / "models" / fam / "checkpoints" / cfg["exp_id"] / f"{model}_{task}_s{seed}{'.pt' if fam == 'tcn' else '.joblib'}"


def run_cfg(cfg, model, task, seed):
    m = cfg["models"][model]
    return {"exp_id": cfg["exp_id"], "status": cfg["status"], "note": cfg["note"], "_config_path": "experiments/configs/m3_compare.json", "seed": seed,
            "data": {**m["data"], "split": cfg["split"], "parts": ["train", "val"]}, "model": {**m["model"], "task": task},
            "params": m.get("params"), "train": cfg["train"]}


@functools.lru_cache(maxsize=1)
def prepared(data_json):
    return D.prepare({"data": json.loads(data_json)})


def fit(job):
    """One run on train and validation only. A finished run is not repeated."""
    cfg, model, task, seed = job
    path, name = ckpt_path(cfg, model, task, seed), f"{model}_{task}_s{seed}"
    if path.exists() and (RESULTS / cfg["exp_id"] / name / "metrics.json").exists():
        return name + " exists"
    torch.set_num_threads(1)
    c = run_cfg(cfg, model, task, seed)
    data = prepared(json.dumps(c["data"], sort_keys=True))
    if c["model"]["family"] == "tcn":
        train.main(c, data, name)
        return name
    set_seed(seed)
    flow = c["data"]["representation"] == "flows"

    def xy(s):
        y = (s["flow_bin"] if task == "binary" else s["flow_y"]) if flow else (s["bin"] if task == "binary" else s["y"])
        return (s["F"] if flow else s["X"].reshape(len(s["X"]), -1)), y

    X, y = xy(data["splits"]["train"])
    clf = make(c["model"]["family"], seed, c["params"]).fit(X, y)
    checkpoint_dir(cfg, "baselines")
    joblib.dump({"clf": clf, "labels": data["labels"], "features": data["features"], "scaler_mean": data["scaler"].mean_.tolist(),
                 "scaler_scale": data["scaler"].scale_.tolist()}, path)
    fz = Frozen(path, task)
    metrics = {}
    for part in ("train", "val"):
        Xp, yp = xy(data["splits"][part])
        metrics[part] = scores(yp, classes(fz.predict(Xp)), names(data["labels"], task))
    write_results(c, data, name, metrics, path, {"n_train": len(X)})
    return name


def train_all(cfg, workers):
    jobs = [(cfg, m, t, s) for m, v in cfg["models"].items() if "checkpoints" not in v for t in cfg["tasks"] for s in cfg["seeds"]]
    with ProcessPoolExecutor(workers) as ex:
        for r in ex.map(fit, jobs):
            print(r, flush=True)
    out = {}
    for m in cfg["models"]:
        for t in cfg["tasks"]:
            for s in cfg["seeds"]:
                p = ckpt_path(cfg, m, t, s)
                out[f"{m}/{t}/s{s}"] = {"path": p.relative_to(REPO_ROOT).as_posix(), "bytes": p.stat().st_size, "sha256": sha256(p)}
                if m == cfg["reference"]:  # the E-M3-TCN-8 files themselves, not a retraining
                    want = json.loads((RESULTS / "E-M3-TCN-8" / f"h1a_{t}_s{s}/metrics.json").read_text())["checkpoint"]["sha256"]
                    assert out[f"{m}/{t}/s{s}"]["sha256"] == want, f"{p} is not the E-M3-TCN-8 checkpoint"
    write_json(FROZEN, out)


def load_frozen(cfg):
    want, out = json.loads(FROZEN.read_text()), {}
    for m in cfg["models"]:
        for t in cfg["tasks"]:
            for s in cfg["seeds"]:
                p, w = ckpt_path(cfg, m, t, s), want[f"{m}/{t}/s{s}"]
                if sha256(p) != w["sha256"]:
                    raise ValueError(f"{p} is not the frozen model")
                out[m, t, s] = Frozen(p, t)
    return out


# ---- scoring

def scores(y, pred, labels):
    """y, pred: class indices, pred -1 (no output) counts as benign. Macro-F1 over the classes that occur in y."""
    pred, K = np.maximum(pred, 0), len(labels)
    C = np.bincount(np.asarray(y) * K + pred, minlength=K * K).reshape(K, K)
    return {**from_confusion(C), "confusion_matrix": {"labels": labels, "rows_true_cols_pred": C.tolist()},
            **per_class(C, labels)}


def from_confusion(C):
    tp, true, called = np.diag(C), C.sum(1), C.sum(0)
    here = true > 0
    f1 = 2 * tp[here] / (true + called)[here]
    return {"n": int(C.sum()), "macro_f1_present": float(f1.mean()), "fpr_benign": float(1 - tp[0] / true[0]) if true[0] else None,
            "attack_recall_any": float(C[1:, 1:].sum() / true[1:].sum()) if true[1:].sum() else None}


def per_class(C, labels):
    tp, true, called = np.diag(C), C.sum(1), C.sum(0)
    return {"per_class": {n: {"n": int(true[i]), "recall": float(tp[i] / true[i]), "precision": float(tp[i] / called[i]) if called[i] else None,
                              "f1": float(2 * tp[i] / (true[i] + called[i]))} for i, n in enumerate(labels) if true[i]}}


def evaluate_set(cfg, frozen, exp_ids, rule="max"):
    """Every model on one unit list. Returns the units, {(model, task, seed): class per unit}, and outputs per unit by model."""
    u = units(exp_ids)
    pred, per_unit = {}, {}
    for m, spec in cfg["models"].items():
        fz = [(t, s, frozen[m, t, s]) for t in cfg["tasks"] for s in cfg["seeds"]]
        fz0 = fz[0][2]
        assert all(np.array_equal(f.scaler.mean_, fz0.scaler.mean_) for _, _, f in fz)  # one input matrix serves every run of a model
        X, unit, order = inputs(spec["data"], spec["model"]["family"], fz0.scaler, exp_ids, u)
        per_unit[m] = {"outputs": len(X), "outputs_without_unit": int((unit < 0).sum()), "outputs_per_covered_unit": float((unit >= 0).sum() / len(set(unit[unit >= 0])))}
        for t, s, f in fz:
            pred[m, t, s] = classes(decide(len(u), unit, order, f.predict(X), rule))
    return u, pred, per_unit


def score_set(cfg, frozen, exp_ids, rule="max"):
    """Metrics per view, model, head and seed for one capture set, plus coverage and the raw decisions."""
    u, pred, per_unit = evaluate_set(cfg, frozen, exp_ids, rule)
    labels = next(iter(frozen.values())).labels
    fam = u.family.map(labels.index).values  # KeyError/ValueError on a family no model knows
    truth = {"binary": (fam > 0).astype(int), "multiclass": fam}
    has = {m: pred[m, cfg["tasks"][0], cfg["seeds"][0]] >= 0 for m in cfg["models"]}
    common = np.logical_and.reduce(list(has.values()))
    count = lambda mask: {k: int(v) for k, v in u.family[mask].value_counts().sort_index().items()}
    out = {"units": len(u), "by_family": count(np.ones(len(u), bool)), "common": {"n": int(common.sum()), "by_family": count(common)},
           "coverage": {m: {"n": int(h.sum()), "share": float(h.mean()), "by_family": count(h), "lost_by_family": count(~h), **per_unit[m]} for m, h in has.items()},
           "metrics": {}}
    for view, mask in (("common", common), ("all", np.ones(len(u), bool))):
        for (m, t, s), p in pred.items():
            out["metrics"].setdefault(view, {}).setdefault(t, {}).setdefault(m, {})[f"s{s}"] = scores(truth[t][mask], p[mask], names(labels, t))
    return out, u, pred, common, truth


def values(res, view, task, model, key="macro_f1_present"):
    return [v[key] for v in res["metrics"][view][task][model].values()]


def capture_bootstrap(cfg, u, pred, mask, y, model, n=10000):
    """95% percentile interval of the seed-mean binary macro-F1 difference to the reference; whole captures are resampled."""
    exps, seeds = sorted(set(u.exp_id)), cfg["seeds"]

    def conf(m):
        return np.array([[np.bincount(y[k] * 2 + np.maximum(pred[m, "binary", s][k], 0), minlength=4).reshape(2, 2)
                          for k in [mask & (u.exp_id == e).values for e in exps]] for s in seeds])
    a, b = conf(model), conf(cfg["reference"])
    rng, d, skipped = np.random.default_rng(0), [], 0
    for _ in range(n):
        w = rng.multinomial(len(exps), [1 / len(exps)] * len(exps))
        A, B = np.tensordot(a, w, (1, 0)), np.tensordot(b, w, (1, 0))
        if A[0][1].sum() == 0:  # only benign captures drawn
            skipped += 1
            continue
        d.append(np.mean([from_confusion(x)["macro_f1_present"] - from_confusion(z)["macro_f1_present"] for x, z in zip(A, B)]))
    return {"low": float(np.percentile(d, 2.5)), "high": float(np.percentile(d, 97.5)), "captures": len(exps), "resamples": len(d), "without_attack": skipped}


def intensity(exp_id):
    """Achieved attack packets/s: packets the attacker sent inside attack-labelled flows, over the label window."""
    m = D.load_manifest(exp_id)
    if not m["label_windows"]:
        return None
    w = m["label_windows"][0]
    f = pd.read_csv(REPO_ROOT / "dataset/processed" / exp_id / "flows_labelled.csv")
    f = f[(f.label == "attack")]
    sent = f.fwd_pkts[f.ip_a == w["attacker_ip"]].sum() + f.bwd_pkts[f.ip_b == w["attacker_ip"]].sum()
    return float(sent / (w["end_ts"] - w["start_ts"]))


def reference_intensity():
    """Mean per family over the phase-3 captures of attacker-01 (seeds 7, 11, 13)."""
    out = {}
    for p in sorted((REPO_ROOT / "dataset/manifests").glob("exp_20261222T0*_v3*.json")):
        m = json.loads(p.read_text())
        if m["label_windows"] and m["label_windows"][0]["attacker_ip"] == h1a.ATTACKER_IP and (REPO_ROOT / m["processed"]).exists():
            out.setdefault(m["attack_family"], []).append(intensity(m["exp_id"]))
    return {f: float(np.mean(v)) for f, v in out.items()}


def intensities(exp_ids):
    ref, out = reference_intensity(), {}
    for e in exp_ids:
        fam, v = D.load_manifest(e)["attack_family"], intensity(e)
        if v is not None:
            out[e] = {"family": fam, "pps": v, "phase3_mean": ref.get(fam), "different_intensity": abs(v / ref[fam] - 1) > 0.2 if fam in ref else None}
    return out


def dump_set(folder, name, res, u, pred):
    """metrics JSON and one row per unit with every model's class (-1 = no output), so any table can be rebuilt without a model."""
    folder.mkdir(parents=True, exist_ok=True)
    write_json(folder / f"metrics_{name}.json", res)
    u.assign(**{f"{m}|{t}|s{s}": p for (m, t, s), p in pred.items()}).to_csv(folder / f"units_{name}.csv.gz", index=False, lineterminator="\n",
                                                                         compression={"method": "gzip", "mtime": 0})


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes((json.dumps(obj, indent=1) + "\n").encode())


# ---- E-M3-CMP-1

def seed17(cfg):
    frozen = load_frozen(cfg)
    exp_ids = json.loads((REPO_ROOT / cfg["split"]).read_text())["splits"]["test"]["exp_ids"]
    res, u, pred, common, truth = score_set(cfg, frozen, exp_ids)
    out, ref = RESULTS / "E-M3-CMP-1", cfg["reference"]
    res["status"] = "exploratory: seed 17 had been scored by tcn_2s before, 8 captures, one per family"
    res["intensity"] = intensities(exp_ids)
    res["difference_to_reference"] = {}
    for view, mask in (("common", common), ("all", np.ones(len(u), bool))):
        for t in cfg["tasks"]:
            for m in cfg["models"]:
                if m == ref:
                    continue
                d = ms(np.array(values(res, view, t, m)) - np.array(values(res, view, t, ref)))
                d["capture_bootstrap_95"] = capture_bootstrap(cfg, u, pred, mask, truth[t], m) if t == "binary" else \
                    "not computed: each family is in one capture, so a resample drops whole classes"
                res["difference_to_reference"].setdefault(view, {}).setdefault(t, {})[m] = d
    dump_set(out, "S17", res, u, pred)
    last, *_ = score_set(cfg, frozen, exp_ids, "last")
    write_json(out / "sensitivity_last_output.json", last)
    print(table(cfg, res))


def table(cfg, res):
    lines = []
    for view in VIEWS:
        for t in cfg["tasks"]:
            lines.append(f"{view} / {t} (n = {res['common']['n'] if view == 'common' else res['units']})")
            for m in cfg["models"]:
                f, p = ms(values(res, view, t, m)), ms(values(res, view, t, m, "fpr_benign"))
                lines.append(f"  {m:11s} macro-F1 {f['mean']:.3f} ({', '.join(f'{v:.3f}' for v in f['values'])})  FPR {p['mean']:.4f}  coverage {res['coverage'][m]['share']:.3f}")
    return "\n".join(lines)


# ---- E-M3-CMP-2

def check_sets(sets):
    """The registered shape: six sets of eight captures, one per family, seed, attacker and network as the condition says."""
    if set(sets) != {f"{c}{s}" for c in "ABC" for s in (19, 23)}:
        raise ValueError(f"need the six registered sets, got {sorted(sets)}")
    base = {d["device_id"]: d["ip"] for d in D.load_manifest(json.loads((REPO_ROOT / load_config(CONFIG)["split"]).read_text())["splits"]["test"]["exp_ids"][0])["devices"]}
    seen = Counter(e for v in sets.values() for e in v["exp_ids"])
    if max(seen.values()) > 1:
        raise ValueError("a capture is in two sets")
    for name, v in sets.items():
        ms_ = [D.load_manifest(e) for e in v["exp_ids"]]
        fams = sorted(m["attack_family"] for m in ms_)
        if fams != sorted(h1a.FAMILIES):
            raise ValueError(f"{name}: need one capture per family, got {fams}")
        for m in ms_:
            ip = {d["device_id"]: d["ip"] for d in m["devices"]}
            by_ip = {i: d for d, i in ip.items()}
            attackers = {(by_ip.get(w["attacker_ip"]), w["attacker_ip"]) for w in m["label_windows"]}
            same_net = all(ip.get(d) == base[d] for d in ("broker", "gateway", "temp-sensor-01"))
            same_att = all(a == ("attacker-01", h1a.ATTACKER_IP) for a in attackers)
            ok = {"A": same_net and same_att, "B": same_net and all(a[0] != "attacker-01" and a[1] != h1a.ATTACKER_IP for a in attackers),
                  "C": not any(ip.get(d) == base[d] for d in ("broker", "gateway", "temp-sensor-01"))}[v["condition"]]
            if v["condition"] != name[0] or not ok or str(m["generator_config"].get("ATTACK_SEED")) != name[1:]:
                raise ValueError(f"{m['exp_id']} is not a condition {name[0]}, seed {name[1:]} capture: attackers {attackers}, addresses {ip}")


def condition_verdict(vals, ok):
    return {2: "supported in both sets", 1: "mixed", 0: "not supported"}[sum(map(ok, vals))]


def compare_verdict(d, a, b):
    """d: six paired differences; a, b: every seed value of the two models."""
    if min(a + b) >= 0.999:
        return "tie at ceiling"
    if np.mean(d) > MARGIN and min(d) > 0:
        return "better than the reference"
    if np.mean(d) < -MARGIN and max(d) < 0:
        return "worse than the reference"
    return "no difference shown"


def summarise(cfg, results):
    """Set values, both variance components (never pooled), and the registered verdicts. results: {set: score_set output}."""
    sets, ref = sorted(results), cfg["reference"]
    out = {"n_sets": len(sets), "n_training_seeds": len(cfg["seeds"]), "variability": {}, "frozen_reference": {}, "architecture": {}}
    for view in VIEWS:
        for t in cfg["tasks"]:
            for m in cfg["models"]:
                for key in ("macro_f1_present", "fpr_benign"):
                    v = {s: ms(values(results[s], view, t, m, key)) for s in sets}
                    seed_sd = {s: v[s]["std"] for s in sets}
                    out["variability"][f"{view}/{t}/{m}/{key}"] = {
                        "set_values_mean_over_seeds": {s: v[s]["mean"] for s in sets},
                        "capture_set": {"n": len(sets), "std_over_all_sets": ms([v[s]["mean"] for s in sets])["std"],
                                        "abs_difference_within_condition": {c: abs(v[f"{c}19"]["mean"] - v[f"{c}23"]["mean"]) for c in "ABC"}},
                        "training_seed": {"n": len(cfg["seeds"]), "std_within_set": seed_sd, "median_std": float(np.median(list(seed_sd.values())))}}
    for c, bounds in BOUNDS.items():
        cols = (("binary", "macro_f1_present", 1), ("multiclass", "macro_f1_present", 1), ("binary", "fpr_benign", -1))
        out["frozen_reference"][f"H{c}"] = {}
        for (t, key, sign), bound in zip(cols, bounds):
            per = {s: values(results[s], "all", t, ref, key) for s in (f"{c}19", f"{c}23")}
            ok = lambda x: sign * x >= sign * bound
            out["frozen_reference"][f"H{c}"][f"{t}/{key}"] = {
                "bound": f"{'>=' if sign > 0 else '<='} {bound}", "role": "primary" if (t, key) == ("binary", "macro_f1_present") else "reported beside it",
                "set_values": {s: float(np.mean(x)) for s, x in per.items()}, "seed_values": per, "verdict": condition_verdict([np.mean(x) for x in per.values()], ok),
                "seeds_on_the_wrong_side": {s: [i for i, x in zip(cfg["seeds"], v) if not ok(x)] for s, v in per.items()},
                "at_ceiling": sign > 0 and min(min(v) for v in per.values()) >= 0.999}
    for t in cfg["tasks"]:
        for m in cfg["models"]:
            if m != ref:
                row = {}
                for view in VIEWS:
                    d = [float(np.mean(values(results[s], view, t, m)) - np.mean(values(results[s], view, t, ref))) for s in sets]
                    row[view] = {"differences": dict(zip(sets, d)), "mean": float(np.mean(d))}
                a, b = ([x for s in sets for x in values(results[s], "common", t, k)] for k in (m, ref))
                out["architecture"][f"{t}/{m}"] = {**row, "role": "primary" if t == "binary" else "secondary",
                                                   "verdict": compare_verdict(list(row["common"]["differences"].values()), a, b)}
    return out


def campaign(cfg):
    out = RESULTS / "E-M3-CMP-2"
    if (out / "summary.json").exists():
        raise SystemExit("E-M3-CMP-2 is already scored; the protocol allows one scoring")
    sets = json.loads(SETS.read_text())
    check_sets(sets)
    frozen = load_frozen(cfg)
    first = {e: h1a.extract(e) for v in sets.values() for e in v["exp_ids"]}  # PCAP hash, flows, labels
    if min(first.values()) <= datetime.fromisoformat(REGISTERED).timestamp():
        raise ValueError("a capture predates the registration")
    results = {}
    for name, v in sorted(sets.items()):
        res, u, pred, *_ = score_set(cfg, frozen, v["exp_ids"])
        results[name] = {**res, "intensity": intensities(v["exp_ids"])}
        dump_set(out, name, results[name], u, pred)
        write_json(out / f"sensitivity_last_output_{name}.json", score_set(cfg, frozen, v["exp_ids"], "last")[0])
        print(name, table(cfg, res), sep="\n", flush=True)
        bins.cache_clear()
    summary = {"registered": REGISTERED, "sets": sets, **summarise(cfg, results)}
    write_json(out / "summary.json", summary)
    print(json.dumps({k: {h: {c: x["verdict"] for c, x in v.items()} if k == "frozen_reference" else v["verdict"] for h, v in summary[k].items()}
                      for k in ("frozen_reference", "architecture")}, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["train", "seed17", "campaign"])
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    torch.set_num_threads(1)
    cfg = load_config(CONFIG)
    {"train": lambda: train_all(cfg, a.workers), "seed17": lambda: seed17(cfg), "campaign": lambda: campaign(cfg)}[a.step]()
