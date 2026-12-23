"""All nine models of the comparison: same ordered units, same labels, same split manifest, same ordered features per representation."""
import hashlib
import json

import joblib
import numpy as np
import pandas as pd
import pytest
import torch

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import logreg, m3

import timebins  # noqa: E402  (models.common.data puts feature-extractor/python on the path)

A, B = load_config(m3.CONFIG), load_config(logreg.CONFIG)
MODELS = {**{m: (A, s) for m, s in A["models"].items()}, **{m: (B, s) for m, s in B["models"].items()}}
S17, S17_LR = m3.RESULTS / "E-M3-CMP-1", m3.RESULTS / "E-M3-CMP-1-logreg"
KEYS = ["exp_id", "device_id", "k", "family"]


def results(m):
    return json.loads(((S17_LR if m in B["models"] else S17) / "metrics_S17.json").read_text())


def runs(m):
    for t in A["tasks"]:
        for s in A["seeds"]:
            cfg = MODELS[m][0]
            yield t, s, m3.RESULTS / ("E-M3-TCN-8" if "checkpoints" in MODELS[m][1] else cfg["exp_id"]) / (f"h1a_{t}_s{s}" if "checkpoints" in MODELS[m][1] else f"{m}_{t}_s{s}")


def split_hash(spec):
    """Hash of the ordered (capture, device selection) lists of train and validation. The two loaders save their copy in different forms, and only E-M3-TCN-8 was given the test part."""
    parts = spec.get("splits", spec)
    rows = {p: [[e["exp_id"], e["device_ids"]] for e in v] if isinstance(v, list) else [[e, v.get("device_ids")] for e in v["exp_ids"]] for p, v in parts.items()}
    return hashlib.sha256(json.dumps([rows["train"], rows["val"]]).encode()).hexdigest()


def group(m):
    return MODELS[m][1]["data"]["representation"]


def test_there_are_nine_models_and_one_ordered_unit_list():
    a, b = pd.read_csv(S17 / "units_S17.csv.gz"), pd.read_csv(S17_LR / "units_S17.csv.gz")
    assert len(MODELS) == 9 and a[KEYS].equals(b[KEYS]) and not a[KEYS[:3]].duplicated().any()
    decided = {c.split("|")[0] for c in [*a.columns, *b.columns] if "|" in c}
    assert decided == set(MODELS)
    exp_ids = json.loads((REPO_ROOT / A["split"]).read_text())["splits"]["test"]["exp_ids"]
    assert list(dict.fromkeys(a.exp_id)) == exp_ids
    if all((REPO_ROOT / D.load_manifest(e)["pcap"]["path"]).exists() for e in exp_ids):
        pd.testing.assert_frame_equal(m3.units(exp_ids), a[KEYS])  # rebuilt from the PCAPs


@pytest.mark.parametrize("m", MODELS)
def test_scored_on_the_same_units_with_the_same_labels(m):
    """Row sums of every confusion matrix are the true classes a model was scored against; the decisions must give that matrix."""
    u = pd.concat([pd.read_csv(S17 / "units_S17.csv.gz"), pd.read_csv(S17_LR / "units_S17.csv.gz").drop(columns=KEYS)], axis=1)
    common = np.logical_and.reduce([u[f"{x}|binary|s0"].values >= 0 for x in A["models"]])
    for view, mask in (("common", common), ("all", np.ones(len(u), bool))):
        for t in A["tasks"]:
            for s in A["seeds"]:
                cm = results(m)["metrics"][view][t][m][f"s{s}"]["confusion_matrix"]
                fam = u.family[mask] if t == "multiclass" else u.family[mask].where(u.family[mask] == D.BENIGN, "attack")
                y = fam.map(cm["labels"].index).values
                assert np.sum(cm["rows_true_cols_pred"], 1).tolist() == np.bincount(y, minlength=len(cm["labels"])).tolist()
                assert m3.scores(y, u[f"{m}|{t}|s{s}"].values[mask], cm["labels"])["confusion_matrix"]["rows_true_cols_pred"] == cm["rows_true_cols_pred"]


@pytest.mark.parametrize("m", MODELS)
def test_same_split_manifest_and_feature_order(m):
    split, first = json.loads((REPO_ROOT / A["split"]).read_text()), next(x for x in MODELS if group(x) == group(m))
    want = [*timebins.FEATURES, "active"] if group(m) == "timebins" else D.feature_names(D.load_schema("0.2.0"))
    for (t, s, d), (_, _, ref) in zip(runs(m), runs(first)):
        r = json.loads((d / "metrics.json").read_text())
        used = json.loads((d / "split.json").read_text())
        assert split_hash(used) == split_hash(split) and r["split_path"] == A["split"]
        assert "checkpoints" in MODELS[m][1] or not used.get("splits", used).get("test")  # models trained for the comparison were not handed the test part
        assert r["data"]["features"] == want == json.loads((ref / "metrics.json").read_text())["data"]["features"]
        assert r["data"]["labels"] == json.loads((ref / "metrics.json").read_text())["data"]["labels"]


@pytest.mark.skipif(not all(m3.ckpt_path(c, m, "binary", 0).exists() for m, (c, _) in MODELS.items()), reason="checkpoints are git-ignored")
def test_checkpoints_carry_the_same_columns_and_scaler():
    """The files that are really loaded. An equal scaler also means equal training rows."""
    seen = {}
    for m, (cfg, spec) in MODELS.items():
        for t in A["tasks"]:
            for s in A["seeds"]:
                p = m3.ckpt_path(cfg, m, t, s)
                c = torch.load(p, weights_only=True) if p.suffix == ".pt" else joblib.load(p)
                now = (list(c["features"]), list(c["labels"]), list(c["scaler_mean"]), list(c["scaler_scale"]))
                assert seen.setdefault((group(m), spec["data"].get("bin_s")), now) == now, m
    assert seen["timebins", 1][:2] == seen["timebins", 2][:2] and len(seen) == 3
