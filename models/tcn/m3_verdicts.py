"""Verdicts for the pre-registered M3 hypotheses, computed from the written result files only.
python -m models.tcn.m3_verdicts   -> experiments/results/E-M3-TCN-verdicts/verdicts.json
Bounds are those of experiments/configs/m3_tcn_protocol.md; do not edit them here."""
import json
from collections import Counter

import numpy as np

from models.common.config import REPO_ROOT

RES, SEEDS = REPO_ROOT / "experiments/results", (0, 1, 2)


def load(n, variant, task):
    return [json.loads((RES / f"E-M3-TCN-{n}" / f"{variant}_{task}_s{s}" / "metrics.json").read_text())["metrics"] for s in SEEDS]


def ms(vals):
    return {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)), "values": [float(v) for v in vals]}


def pooled(groups, keep):
    """Sum the "true>pred" counts of the (capture|device) groups that keep(exp, device) accepts."""
    c = Counter()
    for k, g in groups.items():
        if keep(*k.split("|")):
            c.update(g)
    return c


def binary_scores(c):
    tn, fp, fn, tp = (c[k] for k in ("benign>benign", "benign>attack", "attack>benign", "attack>attack"))
    f1 = lambda a, b, d: 2 * a / (2 * a + b + d) if a + b + d else 0.0
    return {"macro_f1": (f1(tn, fn, fp) + f1(tp, fp, fn)) / 2, "recall": tp / (tp + fn) if tp + fn else None,
            "fpr": fp / (fp + tn) if fp + tn else None, "counts": {"tn": tn, "fp": fp, "fn": fn, "tp": tp}}


def verdict(per_seed, ok):
    if not ok(float(np.mean(per_seed))):
        return "not supported"
    return "supported" if all(ok(v) for v in per_seed) else "supported, not in every seed"


def test_values(n, variant, task, key):
    return [m["test"][key] for m in load(n, variant, task)]


def scan_pair(part_metrics):
    g = pooled(part_metrics["by_exp_device"], lambda e, d: True)
    return {"scan_host>scan_host": g["scan_host>scan_host"], "scan_host>benign": g["scan_host>benign"],
            "scan_host>other_attack": sum(v for k, v in g.items() if k.startswith("scan_host>")) - g["scan_host>scan_host"] - g["scan_host>benign"],
            "benign>scan_host": g["benign>scan_host"], "scan_host_f1": part_metrics["per_class_f1"]["scan_host"]}


def main():
    out = {}
    v = test_values(1, "capture", "binary", "macro_f1_present")
    out["H1a"] = {**ms(v), "verdict": verdict(v, lambda x: x >= 0.90)}
    v = test_values(1, "capture", "multiclass", "macro_f1_present")
    out["H1b"] = {**ms(v), "verdict": verdict(v, lambda x: x >= 0.80)}

    cap, dev = load(1, "capture", "binary"), load(2, "device_held_out", "binary")
    exps = {k.split("|")[0] for k in cap[0]["test"]["by_exp_device"]}
    rows = lambda m: binary_scores(pooled(m["test"]["by_exp_device"], lambda e, d: e in exps and d in ("smart-plug-01", "unseen")))
    a, b = [rows(m) for m in cap], [rows(m) for m in dev]
    n = [sum(x["counts"].values()) for x in a + b]
    assert len(set(n)) == 1, f"matched rows differ: {n}"
    drop = [x["macro_f1"] - y["macro_f1"] for x, y in zip(a, b)]
    out["H2"] = {**ms(drop), "verdict": verdict(drop, lambda x: x < 0.05), "rows": n[0], "familiar_model": a, "held_out_model": b,
                 "full_held_out_test_macro_f1": ms([m["test"]["macro_f1_present"] for m in dev])}

    rec = test_values(3, "family_held_out", "binary", "attack_recall_any")
    fpr = test_values(3, "family_held_out", "binary", "fpr_benign")
    ok = np.mean(rec) >= 0.80 and np.mean(fpr) <= 0.01
    every = all(r >= 0.80 and f <= 0.01 for r, f in zip(rec, fpr))
    fam = load(3, "family_held_out", "binary")
    out["H3"] = {"recall": ms(rec), "fpr": ms(fpr), "verdict": ("supported" if every else "supported, not in every seed") if ok else "not supported",
                 "by_source": {d: [binary_scores(pooled(m["test"]["by_exp_device"], lambda e, x: x == d)) for m in fam]
                               for d in ("attacker-01", "smart-plug-01")}}

    e = {s: test_values(i, s, "binary", "ece") for i, s in ((1, "capture"), (2, "device_held_out"), (3, "family_held_out"))}
    out["H4"] = {s: {**ms(v), "verdict": verdict(v, lambda x: x <= 0.05)} for s, v in e.items()}
    out["H4"]["verdict"] = "supported" if all(np.mean(v) <= 0.05 for v in e.values()) else "not supported"

    out["H5"], base = {}, {"bins": 1, "flows": 6}
    for rep, i in base.items():
        for s, n1 in (("capture", 1), ("device_held_out", 2), ("family_held_out", 3)):
            for task in ("binary", "multiclass"):
                ref = test_values(n1 if rep == "bins" else i, s, task, "macro_f1_present")
                ex = test_values(4, f"{rep}_{s}", task, "macro_f1_present")
                out["H5"][f"{rep}_{s}/{task}"] = {"all": ms(ref), "excluded": ms(ex), "delta_of_means": float(np.mean(ex) - np.mean(ref))}
    for rep in base:
        out["H5"][f"verdict_{rep}"] = "supported" if abs(out["H5"][f"{rep}_capture/binary"]["delta_of_means"]) <= 0.02 else "not supported"

    b1, b2 = test_values(5, "capture", "binary", "macro_f1_present"), test_values(1, "capture", "binary", "macro_f1_present")
    out["H6"] = {"bin1": ms(b1), "bin2": ms(b2), "delta_of_means": float(np.mean(b1) - np.mean(b2)),
                 "verdict": "supported" if abs(np.mean(b1) - np.mean(b2)) <= 0.05 else "not supported"}

    f1 = lambda i: [m["test"]["per_class_f1"]["scan_host"] for m in load(i, "capture", "multiclass")]
    out["H7"] = {"bins_scan_host_f1": ms(f1(1)), "flow8_scan_host_f1": ms(f1(6)), "verdict": "supported" if np.mean(f1(1)) > np.mean(f1(6)) else "not supported"}

    out["scan_host_vs_benign"] = {name: {part: [scan_pair(m[part]) for m in load(i, "capture", "multiclass")] for part in ("test", "val")}
                                  for name, i in (("bin2", 1), ("bin1", 5), ("flow8", 6))}
    # each capture-split test capture holds one family, so counts per capture are binary recall per family
    out["binary_per_test_capture"] = {name: {e: [binary_scores(pooled(m["test"]["by_exp_device"], lambda x, d: x == e)) for m in load(i, "capture", "binary")]
                                             for e in sorted(exps)} for name, i in (("bin2", 1), ("bin1", 5), ("flow8", 6))}
    p = RES / "E-M3-TCN-verdicts" / "verdicts.json"
    p.parent.mkdir(exist_ok=True)
    p.write_text(json.dumps(out, indent=1))
    for k in ("H1a", "H1b", "H2", "H3", "H4", "H6", "H7"):
        print(k, out[k]["verdict"])
    print("H5", out["H5"]["verdict_bins"], "(bins)", out["H5"]["verdict_flows"], "(flows)")


if __name__ == "__main__":
    main()
