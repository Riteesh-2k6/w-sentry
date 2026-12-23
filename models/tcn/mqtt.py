"""E-MQTT-1/2: MQTT-aware inputs against the written rule (protocol: experiments/configs/m3_mqtt_protocol.md).

python -m models.tcn.mqtt --variant F|F+M|F+Mb     forest and TCN on one input variant (3 seeds; the TCN of F is the frozen E-M3-TCN-8)
python -m models.tcn.mqtt --summary                aggregates from files and applies the protocol's decisions
"""
import argparse
import copy
import json
import sys
from types import SimpleNamespace

import numpy as np
import torch
from sklearn.preprocessing import StandardScaler

from models.baselines.train import make
from models.common import data as D
from models.common.config import REPO_ROOT, load_config, set_seed
from models.tcn import train
from models.tcn.model import TCN
from models.tcn.train import predict

sys.path.insert(0, str(REPO_ROOT / "feature-extractor/python"))
import mqttbins  # noqa: E402

VARIANTS = {"F": [], "F+M": mqttbins.FEATURES, "F+Mb": [f for f in mqttbins.FEATURES if f not in mqttbins.POLICY]}
TOPIC = "mqtt_topic_abuse"
OUT = REPO_ROOT / "experiments/results/E-MQTT-1"


def rows_of(s, labels, bins, blind=False):
    """The bins of one split part in loader order (stride 1: one window ends at each bin), with their MQTT counts."""
    zero = dict.fromkeys(mqttbins.FEATURES, 0)
    return [{"exp_id": e, "device_id": d, "bin_index": int(b), "active": float(m[-1]), "label": int(y != 0), "attack_family": labels[y],
             **(zero if blind else bins[e].get((d, int(b)), zero))}
            for e, d, b, m, y in zip(s["exp"], s["device"], s["last"], s["mask"], s["y"])]


def with_mqtt(base, feats, rows, scaler):
    """The flow data with MQTT columns put before the mask column, windowed by the same loader function."""
    if not feats:
        return base
    out = {**base, "features": base["features"][:-1] + feats + ["active"], "splits": {},
           "scaler": SimpleNamespace(mean_=np.r_[base["scaler"].mean_, scaler.mean_], scale_=np.r_[base["scaler"].scale_, scaler.scale_])}
    for name, s in base["splits"].items():
        X, _, y, dev, exp, last = D.bin_windows(rows[name], feats, scaler, base["window"]["n"], 1)
        assert (exp == s["exp"]).all() and (dev == s["device"]).all() and (last == s["last"]).all() and np.array_equal(X[..., -1], s["mask"])
        out["splits"][name] = {**s, "X": np.concatenate([s["X"][..., :-1], X], axis=2)}
    return out


def score(y, pred, labels):
    present = np.unique(y)
    f1 = {labels[k]: float(2 * ((pred == k) & (y == k)).sum() / ((pred == k).sum() + (y == k).sum())) for k in present}
    by, bp = y != 0, pred != 0
    binary = [2 * (bp & by).sum() / (bp.sum() + by.sum()), 2 * (~bp & ~by).sum() / ((~bp).sum() + (~by).sum())]
    k = labels.index(TOPIC)
    return {"n": len(y), "macro_f1": float(np.mean(list(f1.values()))), "binary_macro_f1": float(np.mean(binary)), "per_class_f1": f1,
            "per_class_recall": {labels[c]: float((pred[y == c] == c).mean()) for c in present},
            "topic_true": int((y == k).sum()), "topic_found": int(((pred == k) & (y == k)).sum()), "topic_fp": int(((pred == k) & (y != k)).sum()),
            "benign_alarms": int((bp & ~by).sum()), "missed_attacks": int((~bp & by).sum())}


def hybrid(p, fired, k):
    """The rule owns the topic-abuse class; the model decides among the others."""
    q = p.copy()
    q[:, k] = -1
    return np.where(fired, k, q.argmax(1))


def frozen(cfg, data, seed):
    """Variant F is E-M3-TCN-8 itself: same settings, and retraining seed 0 gave identical confusion matrices."""
    ck = torch.load(REPO_ROOT / f"models/tcn/checkpoints/E-M3-TCN-8/h1a_multiclass_s{seed}.pt", map_location="cpu", weights_only=False)
    assert ck["features"] == data["features"] and ck["labels"] == data["labels"] and np.allclose(ck["scaler_mean"], data["scaler"].mean_)
    mc = cfg["model"]
    model = TCN(len(data["features"]), mc["channels"], mc["kernel_size"], mc["dropout"], len(data["labels"]))
    model.load_state_dict(ck["state_dict"])
    return model.eval()


def run(cfg, variant):
    base = D.prepare(cfg)
    for s in base["splits"].values():
        s["last"] = s["last_bin"]
    labels, k = base["labels"], base["labels"].index(TOPIC)
    bins = {e: mqttbins.exp_bins(e, cfg["data"]["bin_s"]) for s in base["splits"].values() for e in sorted(set(s["exp"]))}
    rows = {n: rows_of(s, labels, bins) for n, s in base["splits"].items()}
    dark = {n: rows_of(s, labels, bins, blind=True) for n, s in base["splits"].items()}
    feats = VARIANTS[variant]
    sc = StandardScaler().fit(np.array([[r[f] for f in feats] for r in rows["train"] if r["active"]], np.float64)) if feats else None
    data, blind = with_mqtt(base, feats, rows, sc), with_mqtt(base, feats, dark, sc)
    res = {"variant": variant, "features": data["features"], "labels": labels, "runs": []}
    for seed in (0, 1, 2):
        c = copy.deepcopy(cfg)
        c.update(exp_id="E-MQTT-1", seed=seed)
        c["model"]["task"] = "multiclass"
        tcn = train.main(c, data, f"{variant.replace('+', '_')}_multiclass_s{seed}") if feats else frozen(c, data, seed)
        set_seed(seed)
        rf = make("rf", seed, {"n_estimators": 200})
        tr = data["splits"]["train"]
        rf.fit(D.window_aggregate(tr["X"]), tr["y"])

        def forest(X):
            p = np.zeros((len(X), len(labels)))
            p[:, rf.classes_] = rf.predict_proba(D.window_aggregate(X))
            return p
        for model, f in (("tcn", lambda s: predict(tcn, s["X"], s["dev"], "multiclass")[0]), ("rf", lambda s: forest(s["X"]))):
            for part in ("train", "val", "test"):
                s = data["splits"][part]
                p, fired = f(s), np.array([r["mqtt_outside_ns"] > 0 for r in rows[part]])
                rec = {"model": model, "seed": seed, "part": part, "scores": {"model": score(s["y"], p.argmax(1), labels)}}
                if not feats:
                    rec["scores"]["hybrid"] = score(s["y"], hybrid(p, fired, k), labels)
                    rec["scores"]["rule"] = score(s["y"], np.where(fired, k, 0), labels)
                else:
                    rec["scores"]["blind"] = score(s["y"], f(blind["splits"][part]).argmax(1), labels)
                res["runs"].append(rec)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"scores_{variant.replace('+', '_')}.json").write_text(json.dumps(res, indent=1))


def summary():
    t = {}
    for v in VARIANTS:
        for r in json.loads((OUT / f"scores_{v.replace('+', '_')}.json").read_text())["runs"]:
            for kind, s in r["scores"].items():
                name = "rule" if kind == "rule" else f"{r['model']} {v}" + ("" if kind == "model" else f" {kind}")
                t.setdefault((r["part"], name), {})[r["seed"]] = s
    keys = ("macro_f1", "binary_macro_f1", "topic_found", "topic_true", "topic_fp", "benign_alarms", "missed_attacks")
    mean = {p: {n: {**{k: float(np.mean([s[k] for s in d.values()])) for k in keys}, "per_seed_topic_fp": [s["topic_fp"] for s in d.values()],
                    "per_seed_macro_f1": [s["macro_f1"] for s in d.values()]} for (q, n), d in t.items() if q == p} for p in ("train", "val", "test")}
    dec = {}
    for p in ("val", "test"):
        m = mean[p]
        g = lambda n, k="macro_f1": m[n][k]
        dec[p] = {"HQ1": {x: g(f"{x} F+M", "topic_fp") < g(f"{x} F", "topic_fp") and g(f"{x} F+M", "topic_found") >= g(f"{x} F", "topic_found") for x in ("tcn", "rf")},
                  "HQ2": {x: g(f"{x} F+Mb", "topic_found") >= 0.8 * g(f"{x} F+Mb", "topic_true") and g(f"{x} F+Mb", "topic_fp") < g(f"{x} F", "topic_fp") for x in ("tcn", "rf")},
                  "gate_a_margin": g("tcn F+M") - max(g("rf F+M"), g("tcn F hybrid"), g("rf F hybrid")), "gate_b_cost_blind": g("tcn F") - g("tcn F+M blind")}
        dec[p]["gate"] = dec[p]["gate_a_margin"] >= 0.01 and dec[p]["gate_b_cost_blind"] >= 0.01
    dec["build_gated_architecture"] = dec["val"]["gate"] and dec["test"]["gate"]
    (OUT / "summary.json").write_text(json.dumps({"mean": mean, "decisions": dec}, indent=1))
    for p in ("val", "test"):
        print(f"\n{p}: detector, macro-F1, binary macro-F1, topic found/true, topic FP, benign alarms, missed attacks")
        for n, s in mean[p].items():
            print(f"  {n:16s} {s['macro_f1']:.3f} {s['binary_macro_f1']:.3f} {s['topic_found']:.1f}/{s['topic_true']:.0f} {s['topic_fp']:.1f} {s['benign_alarms']:.1f} {s['missed_attacks']:.1f}  seeds {[round(x, 3) for x in s['per_seed_macro_f1']]} fp {s['per_seed_topic_fp']}")
    print(json.dumps(dec, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", choices=list(VARIANTS))
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()
    if a.summary:
        summary()
    else:
        cfg = load_config("experiments/configs/m3_tcn_h1a.json")
        run(cfg, a.variant)
