"""Checks behind the M3 TCN runs: class weights, the early-stopping rule, feature exclusion, split leakage.
Run: <venv>/python -m pytest models/tests/test_m3_tcn.py -q"""
import json
from types import SimpleNamespace

import numpy as np
import pytest

from models.audit import identity as I
from models.common import data as D
from models.common.config import REPO_ROOT
from models.tcn import m3
from models.tcn.train import class_weights, evaluate_extras, use_early_stopping


def test_class_absent_from_train_gets_no_weight():
    w = class_weights(np.array([0, 0, 0, 1]), 3).numpy()
    assert w[2] == 0 and np.isclose(w[1] / w[0], 3), "an absent class must not dominate the normalisation"


def test_early_stopping_needs_a_known_attack_in_validation():
    tr = {"y": np.array([0, 1, 1]), "bin": np.array([0, 1, 1])}
    benign, known, unknown = ({"y": np.array(y), "bin": (np.array(y) > 0).astype(int)} for y in ([0, 0], [0, 1], [0, 2]))
    rule = {"early_stopping": "if_val_has_attacks"}
    assert not use_early_stopping(rule, tr, benign, "binary")
    assert use_early_stopping(rule, tr, unknown, "binary") and not use_early_stopping(rule, tr, unknown, "multiclass")
    assert use_early_stopping(rule, tr, known, "multiclass")
    assert not use_early_stopping({"early_stopping": "never"}, tr, known, "binary")
    assert use_early_stopping({}, tr, benign, "binary"), "older configs keep their behaviour"


def test_extras_ignore_classes_missing_from_the_test_part():
    y, pred = np.array([0, 0, 0, 0, 2, 2]), np.array([0, 0, 0, 1, 2, 1])
    s = {"exp": np.array(["e"] * 6), "device": np.array(["d"] * 6)}
    m = evaluate_extras(y, pred, np.eye(3)[pred], s, ["benign", "a", "b"])
    assert m["fpr_benign"] == 0.25 and m["attack_recall_any"] == 1.0
    assert m["per_class_recall"] == {"benign": 0.75, "a": None, "b": 0.5}
    assert np.isclose(m["macro_f1_present"], (2 * .75 / 1.75 + 2 / 3) / 2)
    assert m["by_exp_device"]["e|d"] == {"benign>benign": 3, "benign>a": 1, "b>b": 1, "b>a": 1}


def test_drop_features_keeps_columns_scaler_and_mask_aligned():
    data = {"features": ["a", "b", "c", "active"], "scaler": SimpleNamespace(mean_=np.arange(3.), scale_=np.ones(3)),
            "splits": {"train": {"X": np.arange(8.).reshape(1, 2, 4)}}}
    out = m3.drop_features(data, ["b"])
    assert out["features"] == ["a", "c", "active"] and out["splits"]["train"]["X"][0, 0].tolist() == [0, 2, 3]
    assert out["scaler"].mean_.tolist() == [0, 2]
    with pytest.raises(ValueError):
        m3.drop_features(data, ["proto"])  # excluding a feature the representation does not have is an error, not a no-op


def test_a_device_capture_pair_in_two_splits_is_refused():
    with pytest.raises(ValueError):
        m3.check_disjoint({"train": [("e", "d1")], "test": [("e", "d1")]})
    m3.check_disjoint({"train": [("e", "d1")], "test": [("e", "d2")]})


def test_every_m3_config_uses_feature_role_columns_only():
    cfgs = sorted((REPO_ROOT / "experiments/configs").glob("m3_tcn_*.json"))
    for p in cfgs:
        c = json.loads(p.read_text())
        for v in c["variants"]:
            d = {**c["data"], **v.get("data", {})}
            feats, schema = m3.feature_list(d)
            assert feats == [f["name"] for f in schema["fields"] if f["role"] == "feature" and f["name"] not in d.get("exclude_features", [])]
            assert I.violations(feats, schema) == []


def test_verdict_scores_from_counts():
    from collections import Counter

    from models.tcn.m3_verdicts import binary_scores, pooled, verdict
    g = {"e1|a": {"benign>benign": 3, "attack>attack": 1}, "e1|b": {"benign>attack": 1}, "e2|a": {"attack>benign": 1}}
    c = pooled(g, lambda e, d: d == "a")
    assert c == Counter({"benign>benign": 3, "attack>attack": 1, "attack>benign": 1})
    s = binary_scores(c)
    assert s["recall"] == 0.5 and s["fpr"] == 0 and np.isclose(s["macro_f1"], (6 / 7 + 2 / 3) / 2)
    ok = lambda x: x >= 0.9
    assert [verdict(v, ok) for v in ([.9, 1, 1], [.85, 1, 1], [.5, 1, 1])] == ["supported", "supported, not in every seed", "not supported"]
