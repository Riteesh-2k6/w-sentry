"""Where E-M3-TCN-8 calls benign bins mqtt_topic_abuse. Reads saved checkpoints; trains nothing.

python -m models.audit.mqtt_topic_errors      writes experiments/results/E-M3-ERR-1/errors.json
"""
import json
from collections import Counter

import numpy as np
import torch

from models.common.config import REPO_ROOT
from models.tcn import m3
from models.tcn.model import TCN
from models.tcn.train import predict

RUN = REPO_ROOT / "experiments/results/E-M3-TCN-8"
CLS = "mqtt_topic_abuse"


def classify(attack_last, dev, attacker, i, n):
    """Relation of a false positive's last bin to the true topic-abuse bins of the same capture."""
    if not len(attack_last):
        return "no topic abuse in capture"
    if dev != attacker:
        return "other device, same capture"
    if 0 < i - attack_last.max() < n:
        return "after the attack, attack still in window"
    if attack_last.min() <= i <= attack_last.max():
        return "between attack bins"
    return "attacker, clear of the attack"


def analyse():
    out, data = {"class": CLS, "seeds": {}}, None
    for s in (0, 1, 2):
        cfg = json.loads((RUN / f"h1a_multiclass_s{s}/config.json").read_text())
        saved = json.loads((RUN / f"h1a_multiclass_s{s}/metrics.json").read_text())["metrics"]
        data = data or m3.prepare(cfg)
        mc, labels, k = cfg["model"], data["labels"], data["labels"].index(CLS)
        ck = torch.load(REPO_ROOT / f"models/tcn/checkpoints/E-M3-TCN-8/h1a_multiclass_s{s}.pt", map_location="cpu", weights_only=False)
        model = TCN(len(data["features"]), mc["channels"], mc["kernel_size"], mc["dropout"], len(labels))
        model.load_state_dict(ck["state_dict"])
        nf = len(data["scaler"].mean_)
        for part in ("train", "val", "test"):
            sp = data["splits"][part]
            p, pred = predict(model, sp["X"], sp["dev"], "multiclass")
            cm = np.zeros((len(labels),) * 2, int)
            np.add.at(cm, (sp["y"], pred), 1)
            assert part not in saved or cm.tolist() == saved[part]["confusion_matrix"]["rows_true_cols_pred"], "checkpoint does not reproduce the saved matrix"
            raw = sp["X"][:, -1, :nf] * data["scaler"].scale_ + data["scaler"].mean_
            feats = np.array(data["features"][:nf])
            rows = []
            for j in np.where((pred == k) & (sp["y"] != k))[0]:
                here = (sp["exp"] == sp["exp"][j]) & (sp["y"] == k)
                attacker = sp["device"][here][0] if here.any() else None
                rows.append({"exp": str(sp["exp"][j]), "device": str(sp["device"][j]), "last_bin": int(sp["last_bin"][j]), "true": labels[sp["y"][j]],
                             "p": round(float(p[j, k]), 3), "p_true": round(float(p[j, sp["y"][j]]), 3),
                             "relation": classify(sp["last_bin"][here], sp["device"][j], attacker, sp["last_bin"][j], sp["X"].shape[1]),
                             "active": bool(sp["X"][j, -1, -1]),
                             "bin": {f: round(float(v), 2) for f, v in zip(feats, raw[j]) if abs(v) > 1e-6} if sp["X"][j, -1, -1] else {}})
            prec = {c: round(cm[i, i] / cm[:, i].sum(), 3) if cm[:, i].sum() else None for i, c in enumerate(labels)}
            rec = {c: round(cm[i, i] / cm[i].sum(), 3) if cm[i].sum() else None for i, c in enumerate(labels)}
            t = sp["y"] == k
            out["seeds"].setdefault(str(s), {})[part] = {
                "labels": labels, "confusion": cm.tolist(), "precision": prec, "recall": rec, "false_positives": rows,
                "by_relation": dict(Counter(r["relation"] for r in rows)), "by_device": dict(Counter(r["device"] for r in rows)),
                "by_capture": dict(Counter(r["exp"] for r in rows)),
                "true_bins_median": {f: round(float(v), 2) for f, v in zip(feats, np.median(raw[t], 0))}}
    return out


if __name__ == "__main__":
    res = analyse()
    d = REPO_ROOT / "experiments/results/E-M3-ERR-1"
    d.mkdir(parents=True, exist_ok=True)
    (d / "errors.json").write_text(json.dumps(res, indent=1))
    for s, parts in res["seeds"].items():
        for part, r in parts.items():
            print(f"seed {s} {part}: precision {r['precision'][CLS]} recall {r['recall'][CLS]} FP {len(r['false_positives'])}", r["by_relation"], r["by_device"], {k[4:20] + k[-14:]: v for k, v in r["by_capture"].items()})
