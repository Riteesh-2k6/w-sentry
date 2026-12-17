"""
Print the LaTeX rows of the paper's Step 0 and Experiment 4 tables straight from the saved
summaries, so no number in those tables is copied by hand. Edge-IIoTset comes from the
runs with its seven session fields also dropped (scripts/run_edge_noshortcut.py).

usage (repo root): python paper/conference/make_tables.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAME = {"wsn": "WSN-DS", "cic": "CICIoT2023", "edge": "Edge-IIoTset"}
MODEL = {"rf": "RF", "xgb": "XGBoost", "hybrid": "Hybrid"}


def ms(v, scale=100, nd=2):
    """mean with the sample std as a subscript, e.g. 99.71$_{\\pm 0.01}$"""
    return f"{scale * v['mean']:.{nd}f}$_{{\\pm {scale * v['std']:.{nd}f}}}$"


def step0():
    s = json.loads((ROOT / "data/processed/step0/summary.json").read_text())
    s |= json.loads((ROOT / "data/processed/step0_noshortcut/summary.json").read_text())
    for ds in NAME:
        first = True
        for m in MODEL:
            r = s[f"{ds}/{m}"]
            assert len(r["seeds"]) == 5, (ds, m, r["seeds"])
            cells = [ms(r[k]) for k in ("accuracy", "macro_f1", "balanced_accuracy", "roc_auc", "far")]
            lead = (f"\\multirow{{3}}{{*}}{{{NAME[ds]} ({100 * r['majority_baseline']['mean']:.1f})}}"
                    if first else "")
            print(f"{lead} & {MODEL[m]} & " + " & ".join(cells) + r" \\")
            first = False
        print(r"\hline")


def exp4():
    s = json.loads((ROOT / "data/processed/exp4/summary.json").read_text())
    s |= json.loads((ROOT / "data/processed/exp4_noshortcut/summary.json").read_text())
    fams = sorted({tuple(k.split("/")[:2]) for k in s}, key=lambda t: (list(NAME).index(t[0]), t[1]))
    xgb_lower = 0
    for ds, fam in fams:
        rf, xg = s[f"{ds}/{fam}/rf"], s[f"{ds}/{fam}/xgb"]
        assert len(rf["seeds"]) == len(xg["seeds"]) == 5
        xgb_lower += xg["auroc_unknown"]["mean"] < rf["auroc_unknown"]["mean"]
        cells = [f"{rf[k]['mean']:.2f}" for k in ("auroc_unknown", "detect_at_5pct_fpr", "alerted_as_attack")]
        cells += [f"{xg[k]['mean']:.2f}" for k in ("auroc_unknown", "alerted_as_attack")]
        print(f"{NAME[ds]} & {fam} & " + " & ".join(cells) + r" \\")
    print(f"% XGBoost AUROC below RF for {xgb_lower} of {len(fams)} families")


if __name__ == "__main__":
    step0()
    print()
    exp4()
