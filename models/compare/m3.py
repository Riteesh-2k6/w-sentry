"""Matched comparison of frozen models (E-M3-CMP-1, E-M3-CMP-2). Protocol: experiments/configs/m3_independent_protocol.md.

python -m models.compare.m3 train      fit the models of experiments/configs/m3_compare.json, write m3_frozen_models.json
python -m models.compare.m3 seed17     E-M3-CMP-1, exploratory
python -m models.compare.m3 preflight [EXP_ID ...]   every check of the campaign without a model; with ids, only those captures
python -m models.compare.m3 campaign   E-M3-CMP-2, needs experiments/configs/m3_campaign_sets.json with all six sets

Every model gives one decision per (capture, device, 2 s interval); the unit list and its labels are timebins.py's 2 s rows.
"""
import argparse
import functools
import json
import re
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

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

import flowmeter  # noqa: E402  (models.common.data puts feature-extractor/python on the path)
import label_join  # noqa: E402
import timebins  # noqa: E402

CONFIG = REPO_ROOT / "experiments/configs/m3_compare.json"
FROZEN = REPO_ROOT / "experiments/configs/m3_frozen_models.json"
SETS = REPO_ROOT / "experiments/configs/m3_campaign_sets.json"
REGISTRY = REPO_ROOT / "EXPERIMENT_REGISTRY.md"
RESULTS = REPO_ROOT / "experiments/results"
UNIT_S = 2.0
REGISTERED = "2026-12-22T12:38:45+00:00"  # commit d295fce
BOUNDS = {"A": (0.90, 0.80, 0.005), "B": (0.90, 0.80, 0.005), "C": (0.80, 0.70, 0.015)}  # binary, multi-class macro-F1; binary FPR
MARGIN = 0.02
MAX_OVERRUN_S = 60  # a capture that spans more than the requested duration plus this is rejected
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
    if np.isnan(P).any():
        raise ValueError("NaN in the model output; it would pass for a unit without output")
    score = np.zeros(len(P)) if rule == "last" else (P[:, 1] if P.shape[1] == 2 else 1 - P[:, 0])
    ix = np.lexsort((order, score, unit))
    ix = ix[unit[ix] >= 0]
    ix = ix[np.append(unit[ix][1:] != unit[ix][:-1], True)[:len(ix)]]  # sorted by unit: the last row of each run has the highest key
    out = np.full((n_units, P.shape[1]), np.nan)
    out[unit[ix]] = P[ix]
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
        if np.isnan(X).any() or np.isnan(np.asarray(t, float)).any():
            raise ValueError(f"{e}: NaN in the model input; it would shrink coverage silently")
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
    return {"exp_id": cfg["exp_id"], "status": cfg["status"], "note": cfg["note"], "_config_path": Path(cfg.get("_config_path", "experiments/configs/m3_compare.json")).as_posix(), "seed": seed,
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


def train_all(cfg, workers, frozen=FROZEN):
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
    write_json(frozen, out)


def load_frozen(cfg, frozen=FROZEN):
    want, out = json.loads(Path(frozen).read_text()), {}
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


def score_set(cfg, frozen, exp_ids, rule="max", common_of=None):
    """Metrics per view, model, head and seed for one capture set, plus coverage and the raw decisions.
    common_of: the models that define the common set (default all of cfg's)."""
    u, pred, per_unit = evaluate_set(cfg, frozen, exp_ids, rule)
    labels = next(iter(frozen.values())).labels
    fam = u.family.map(labels.index).values  # KeyError/ValueError on a family no model knows
    truth = {"binary": (fam > 0).astype(int), "multiclass": fam}
    has = {m: pred[m, cfg["tasks"][0], cfg["seeds"][0]] >= 0 for m in cfg["models"]}
    common = np.logical_and.reduce([has[m] for m in common_of or has])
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

def base_devices():
    """{device_id: ip} of phase 3 without the attacker."""
    m = D.load_manifest(json.loads((REPO_ROOT / load_config(CONFIG)["split"]).read_text())["splits"]["test"]["exp_ids"][0])
    return {d["device_id"]: d["ip"] for d in m["devices"] if d["role"] != "attacker"}


def refuse(m, name, why):
    raise ValueError(f"{m['exp_id']} does not belong in {name}: {why}")


def attackers_of(m):
    """Every (device_id, ip) the manifest names as attacker: label windows, inventory role, attacker_identity. A benign capture has the last two."""
    by_ip = {d["ip"]: d["device_id"] for d in m["devices"]}
    out = {(by_ip.get(w["attacker_ip"]), w["attacker_ip"]) for w in m["label_windows"]} | {(d["device_id"], d["ip"]) for d in m["devices"] if d.get("role") == "attacker"}
    if m.get("attacker_identity"):
        out.add((m["attacker_identity"]["device_id"], m["attacker_identity"]["ip"]))
    return out


def rejected_captures():
    """Captures of registry rows whose id ends in -fail or -rej (with an optional number) or whose status is failed."""
    out = set()
    for line in REGISTRY.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if len(cells) > 3 and (re.search(r"-(fail|rej)\d*$", cells[0]) or cells[-2].startswith("failed")):
            out |= set(re.findall(r"exp_\d{8}T\d{6}Z_[\w-]+", cells[2]))
    return out


def check_common(name, m):
    """What every new capture needs, whatever its condition. Returns {device_id: ip}."""
    ip = {d["device_id"]: d["ip"] for d in m["devices"]}
    if m.get("smoke") or "_smoke_" in m["exp_id"]:
        refuse(m, name, "it is a smoke capture")
    if m["exp_id"] in rejected_captures():
        refuse(m, name, "the registry lists it as rejected")
    cap, asked = m["capture"], m.get("requested_duration_s")
    span = cap["last_packet_ts"] - cap["first_packet_ts"]
    if not asked or span > asked + MAX_OVERRUN_S:
        refuse(m, name, f"it spans {span:.1f} s, requested {asked} s")
    if m.get("condition") != name[0] or m.get("capture_set") != name:
        refuse(m, name, f"the manifest says condition {m.get('condition')}, set {m.get('capture_set')}")
    if len(set(ip.values())) != len(m["devices"]) or len(ip) != len(m["devices"]):
        refuse(m, name, "two inventory entries share an id or an address")
    lost = sorted(d for d in base_devices() if not ip.get(d))
    if lost:
        refuse(m, name, f"devices missing from the inventory: {lost}")
    if (m["attack_family"] == "none") != (not m["label_windows"]) or any(w["label"] != m["attack_family"] for w in m["label_windows"]):
        refuse(m, name, "label windows and attack_family disagree")
    for w in m["label_windows"]:
        if w["attacker_ip"] not in ip.values():
            refuse(m, name, f"window attacker {w['attacker_ip']} is no inventory device")
        if not 0 < w.get("start_ts", 0) < w.get("end_ts", 0):
            refuse(m, name, "a label window has no absolute start and end")
    return ip


def check_manifest(name, m):
    """One capture of set A19 .. C23: seed, attacker and network as the condition says."""
    ip, base, att = check_common(name, m), base_devices(), attackers_of(m)
    if str(m["generator_config"].get("ATTACK_SEED")) != name[1:]:
        refuse(m, name, f"seed {m['generator_config'].get('ATTACK_SEED')}")
    if len(att) != 1:
        refuse(m, name, f"it names {len(att)} attackers: {sorted(map(str, att))}")
    (dev, addr), = att
    if ip.get(dev) != addr:
        refuse(m, name, f"attacker {dev} at {addr} is not in the inventory")
    if (dev == "attacker-01") != (name[0] != "B") or (addr == h1a.ATTACKER_IP) != (name[0] == "A"):
        refuse(m, name, f"wrong attacker for condition {name[0]}: {dev} at {addr}")
    same = [d for d in base if ip[d] == base[d]]
    if len(same) != (0 if name[0] == "C" else len(base)):
        refuse(m, name, f"wrong network for condition {name[0]}: phase-3 addresses at {same}")


def no_repeats(exp_ids):
    bad = [e for e, n in Counter(exp_ids).items() if n > 1]
    if bad:
        raise ValueError(f"captures listed twice: {bad}")


def check_sets(sets):
    """The registered shape: six sets of eight captures, one per family, each capture as its condition says."""
    if set(sets) != {f"{c}{s}" for c in "ABC" for s in (19, 23)}:
        raise ValueError(f"need the six registered sets, got {sorted(sets)}")
    no_repeats(e for v in sets.values() for e in v["exp_ids"])
    for name, v in sets.items():
        ms_ = [D.load_manifest(e) for e in v["exp_ids"]]
        fams = sorted(m["attack_family"] for m in ms_)
        if fams != sorted(h1a.FAMILIES):
            raise ValueError(f"{name}: need one capture per family, got {fams}")
        if (v["condition"], str(v["seed"])) != (name[0], name[1:]):
            raise ValueError(f"{name}: the set file says condition {v['condition']}, seed {v['seed']}")
        for m in ms_:
            check_manifest(name, m)


def verify_flows(exp_id, folder=None):
    """PCAP against the manifest hash, then a fresh extraction and label join: the files the models read must equal it. Returns the hashes.
    Missing files are written; different ones stop the run, because a stale flows.csv would move the flow models only."""
    m = D.load_manifest(exp_id)
    pcap, folder = REPO_ROOT / m["pcap"]["path"], Path(folder or REPO_ROOT / "dataset/processed" / exp_id)
    if sha256(pcap) != m["pcap"]["sha256"]:
        raise ValueError(f"{exp_id}: PCAP does not match the manifest hash")
    out = {"pcap_sha256": m["pcap"]["sha256"]}
    with tempfile.TemporaryDirectory() as tmp:
        flows, labelled = Path(tmp) / "flows.csv", Path(tmp) / "flows_labelled.csv"
        flowmeter.extract(pcap, flows)
        label_join.join(REPO_ROOT / "dataset/manifests" / f"{exp_id}.json", flows, labelled, update_manifest=False)
        want = m.get("labels", {}).get("labelled_sha256")
        if want and sha256(labelled) != want:
            raise ValueError(f"{exp_id}: a fresh extraction does not reproduce the manifest's labelled_sha256")
        folder.mkdir(parents=True, exist_ok=True)
        for f in (flows, labelled):
            out[f"{f.stem}_sha256"] = sha256(f)
            if not (folder / f.name).exists():
                (folder / f.name).write_bytes(f.read_bytes())
            elif sha256(folder / f.name) != sha256(f):
                raise ValueError(f"{exp_id}: {folder / f.name} is stale, it differs from a fresh extraction")
    return out


def check_capture(cfg, exp_id, registered=None):
    """Hashes, truth and model inputs of one capture, with no model: anything that would fail or bend the scoring fails here."""
    m, rec = D.load_manifest(exp_id), verify_flows(exp_id)
    if registered and m["capture"]["first_packet_ts"] <= datetime.fromisoformat(registered).timestamp():
        raise ValueError(f"{exp_id} was recorded before the registration")
    u, fam = units([exp_id]), m["attack_family"]
    att = u[u.family != D.BENIGN]
    ip = {d["ip"]: d["device_id"] for d in m["devices"]}
    planned = {(ip[w["attacker_ip"]], w["label"]) for w in m["label_windows"]}  # Phase 6: several attacks by several devices ("several")
    if fam == "none" and len(att):
        raise ValueError(f"{exp_id}: a benign capture with {len(att)} attack units")
    if fam != "none" and (set(zip(att.device_id, att.family)) != planned or (fam != "several" and {f for _, f in planned} != {fam})):
        raise ValueError(f"{exp_id}: attack units {att.groupby(['device_id', 'family']).size().to_dict()}, expected {fam} from {sorted(planned)}")
    rec["units"] = {k: int(v) for k, v in u.family.value_counts().sort_index().items()}
    plain, rec["units_with_output"] = SimpleNamespace(transform=lambda x: x), {}
    for name, spec in cfg["models"].items():
        _, unit, _ = inputs(spec["data"], spec["model"]["family"], plain, [exp_id], u)
        rec["units_with_output"][name] = len(set(unit[unit >= 0].tolist()))
    if not all(rec["units_with_output"].values()):
        raise ValueError(f"{exp_id}: a model has no output at all: {rec['units_with_output']}")
    return rec


def preflight(cfg, exp_ids, registered=None):
    """check_capture for every capture, before a model is loaded. Reports all problems at once."""
    out, bad = {}, []
    for e in exp_ids:
        try:
            out[e] = check_capture(cfg, e, registered)
        except Exception as x:
            bad.append(f"{type(x).__name__}: {x}")
        bins.cache_clear()
    if bad:
        raise ValueError("preflight failed, nothing scored:\n  " + "\n  ".join(bad))
    return out


def staging(out):
    return out.with_name(out.name + ".partial")


def refuse_second_scoring(out):
    """Complete or partial output of an earlier scoring, in place or in the staging folder, stops the run."""
    for p in (out, staging(out)):
        if p.exists():
            raise SystemExit(f"{p} exists: scored already, or a scoring broke off while writing. The protocol allows one scoring; do not delete it to run again")


def publish(out, write):
    """write(folder) fills the staging folder, which then becomes `out` in one rename."""
    staging(out).mkdir(parents=True)
    write(staging(out))
    staging(out).rename(out)


def meets(x, bound, sign):
    """x >= bound (sign 1) or x <= bound (sign -1). 1e-9 absorbs rounding: 11 false alarms in 550 units are 0.020000000000000018 as 1 - tp/true, and lie on the bound 0.02, not beyond it."""
    return sign * x >= sign * bound - 1e-9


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
            ok = lambda x: meets(x, bound, sign)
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
    """All sets or none: nothing is printed or written before every set is scored."""
    out = RESULTS / "E-M3-CMP-2"
    refuse_second_scoring(out)
    sets = json.loads(SETS.read_text())
    check_sets(sets)
    checked = preflight(cfg, [e for v in sets.values() for e in v["exp_ids"]], REGISTERED)
    frozen, scored = load_frozen(cfg), {}
    for name, v in sorted(sets.items()):
        res, u, pred, *_ = score_set(cfg, frozen, v["exp_ids"])
        scored[name] = ({**res, "intensity": intensities(v["exp_ids"])}, u, pred, score_set(cfg, frozen, v["exp_ids"], "last")[0])
        bins.cache_clear()
    summary = {"registered": REGISTERED, "sets": sets, "preflight": checked, **summarise(cfg, {k: v[0] for k, v in scored.items()})}

    def write(folder):
        for name, (res, u, pred, last) in scored.items():
            dump_set(folder, name, res, u, pred)
            write_json(folder / f"sensitivity_last_output_{name}.json", last)
        write_json(folder / "summary.json", summary)
    publish(out, write)
    for name, v in scored.items():
        print(name, table(cfg, v[0]), sep="\n")
    print(json.dumps({k: {h: {c: x["verdict"] for c, x in v.items()} if k == "frozen_reference" else v["verdict"] for h, v in summary[k].items()}
                      for k in ("frozen_reference", "architecture")}, indent=1))


def preflight_only(cfg, exp_ids):
    """The campaign's checks, no model. Without ids the full campaign; with ids each capture against the set its manifest names."""
    if exp_ids:
        for e in exp_ids:
            m = D.load_manifest(e)
            check_manifest(str(m.get("capture_set")), m)
    else:
        sets = json.loads(SETS.read_text())
        check_sets(sets)
        exp_ids = [e for v in sets.values() for e in v["exp_ids"]]
    print(json.dumps(preflight(cfg, exp_ids, REGISTERED), indent=1))
    print("preflight passed:", len(exp_ids), "captures, no model loaded")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["train", "seed17", "preflight", "campaign"])
    ap.add_argument("exp_ids", nargs="*", help="preflight only")
    ap.add_argument("--workers", type=int, default=6)
    a = ap.parse_args()
    torch.set_num_threads(1)
    cfg = load_config(CONFIG)
    {"train": lambda: train_all(cfg, a.workers), "seed17": lambda: seed17(cfg), "campaign": lambda: campaign(cfg),
     "preflight": lambda: preflight_only(cfg, a.exp_ids)}[a.step]()
