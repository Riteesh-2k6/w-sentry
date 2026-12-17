"""
Print every number the paper takes from the Edge-IIoTset shortcut ablation: Table IV and V
rows, and the ranges quoted in the text, from saved runs only.
Main results: WSN-DS and CICIoT2023 from data/processed/step0 and exp4; Edge-IIoTset from
step0_noshortcut and exp4_noshortcut (seven session fields also dropped).

usage (repo root): python paper/conference/edge_noshortcut_numbers.py
"""
import json
from pathlib import Path
from statistics import mean, stdev

ROOT = Path(__file__).resolve().parents[2]
P = ROOT / "data/processed"
MODELS = ("rf", "xgb", "hybrid")
MET = ("accuracy", "macro_f1", "balanced_accuracy", "roc_auc", "far")


def runs(d, ds, m):
    rs = [json.loads((P / d / "runs" / f"{ds}__{m}__seed{s}.json").read_text()) for s in range(5)]
    return [r["metrics"] for r in rs]


def agg(ms, key):
    v = [100 * m[key] for m in ms]
    return mean(v), stdev(v)


main = {("wsn", m): runs("step0", "wsn", m) for m in MODELS}
main |= {("cic", m): runs("step0", "cic", m) for m in MODELS}
main |= {("edge", m): runs("step0_noshortcut", "edge", m) for m in MODELS}
old = {m: runs("step0", "edge", m) for m in MODELS}

print("Table IV, Edge-IIoTset rows (shortcut fields dropped):")
for m in MODELS:
    cells = [f"{a:.2f}$_{{\\pm {s:.2f}}}$" for a, s in (agg(main["edge", m], k) for k in MET)]
    print(f"{ {'rf': 'RF', 'xgb': 'XGBoost', 'hybrid': 'Hybrid'}[m]} & " + " & ".join(cells) + r" \\")
print("features:", len(json.loads((P / "step0_noshortcut/runs/edge__rf__seed0.json").read_text())["features"]))

g = {k: agg(v, "accuracy")[0] for k, v in main.items()}
print(f"\nmin accuracy, all datasets and models: {min(g.values()):.2f} ({min(g, key=g.get)})")
print(f"max accuracy: {max(g.values()):.2f}")
for key in ("macro_f1", "balanced_accuracy", "roc_auc"):
    vals = {k: agg(v, key)[0] for k, v in main.items() if k[0] in ("cic", "edge")}
    print(f"{key} range over CIC+Edge: {min(vals.values()):.2f} to {max(vals.values()):.2f}")
print(f"min ROC-AUC everywhere: {min(agg(v, 'roc_auc')[0] for v in main.values()):.2f}")
for ds in ("wsn", "cic", "edge"):
    h = {k: agg(main[ds, 'hybrid'], k)[0] for k in ("accuracy", "macro_f1")}
    for t in ("rf", "xgb"):
        print(f"{ds}: {t} minus hybrid  acc {agg(main[ds, t], 'accuracy')[0] - h['accuracy']:.2f}"
              f"  macro-F1 {agg(main[ds, t], 'macro_f1')[0] - h['macro_f1']:.2f}")
    print(f"{ds}: FAR " + ", ".join(f"{m} {agg(main[ds, m], 'far')[0]:.2f}" for m in MODELS))
    d = max(abs(agg(main[ds, 'rf'], k)[0] - agg(main[ds, 'xgb'], k)[0]) for k in MET)
    print(f"{ds}: largest RF-XGBoost gap on any metric {d:.2f}")
print("Edge spoofing (MITM, class 2) recall: " +
      ", ".join(f"{m} {100 * mean(r['per_class']['2']['recall'] for r in main['edge', m]):.1f}" for m in MODELS))

print("\nAblation: with shortcut fields -> without (Edge-IIoTset, mean of five seeds)")
for m in MODELS:
    print(f"  {m}: " + "  ".join(f"{k} {agg(old[m], k)[0]:.2f}->{agg(main['edge', m], k)[0]:.2f}" for k in MET))

# Experiment 2 (exp4)
e_main = json.loads((P / "exp4/summary.json").read_text())
e_edge = json.loads((P / "exp4_noshortcut/summary.json").read_text())
s = {k: v for k, v in e_main.items() if not k.startswith("edge/")} | e_edge
assert all(v["seeds"] == [0, 1, 2, 3, 4] for v in s.values())
print("\nTable V, Edge-IIoTset rows (shortcut fields dropped):")
fams = sorted({k.split("/")[1] for k in e_edge})
for f in fams:
    rf, xg = s[f"edge/{f}/rf"], s[f"edge/{f}/xgb"]
    c = [f"{rf[k]['mean']:.2f}" for k in ("auroc_unknown", "detect_at_5pct_fpr", "alerted_as_attack")]
    c += [f"{xg[k]['mean']:.2f}" for k in ("auroc_unknown", "alerted_as_attack")]
    print(f"{f} & " + " & ".join(c) + r" \\")
for m in ("rf", "xgb"):
    al = [s[f"edge/{f}/{m}"]["alerted_as_attack"]["mean"] for f in fams]
    de = [s[f"edge/{f}/{m}"]["detect_at_5pct_fpr"]["mean"] for f in fams]
    print(f"edge {m}: attack share {min(al):.4f} to {max(al):.4f}; detection max {max(de):.4f}")
fam_keys = sorted({k.rsplit("/", 1)[0] for k in s})
lower = sum(s[f"{k}/xgb"]["auroc_unknown"]["mean"] < s[f"{k}/rf"]["auroc_unknown"]["mean"] for k in fam_keys)
print(f"XGBoost ROC-AUC below RF for {lower} of {len(fam_keys)} families")
print(f"largest std across seeds, any family/metric: "
      f"{max(v[k]['std'] for v in s.values() for k in ('auroc_unknown', 'detect_at_5pct_fpr', 'alerted_as_attack')):.3f}")
floods = ["cic/DDoS", "cic/DoS", "cic/Mirai", "edge/DDoS"]
print("unseen flooding attack share: " + ", ".join(
    f"{k}/{m} {s[f'{k}/{m}']['alerted_as_attack']['mean']:.4f}" for k in floods for m in ("rf", "xgb")))
print("\nExp 2 Edge, with shortcut fields -> without:")
for f in fams:
    for m in ("rf", "xgb"):
        a, b = e_main[f"edge/{f}/{m}"], e_edge[f"edge/{f}/{m}"]
        print(f"  {f:9s} {m:3s} " + "  ".join(f"{k[:6]} {a[k]['mean']:.2f}->{b[k]['mean']:.2f}"
                                             for k in ("auroc_unknown", "detect_at_5pct_fpr", "alerted_as_attack")))
