"""Checks for the M3 baseline runner: split membership, device filter, support-aware macro-F1, identity guard."""
import numpy as np
import pytest

from models.audit.identity import check_features
from models.baselines import m3
from models.common import data as D
from models.common.config import REPO_ROOT


def test_macro_f1_ignores_classes_with_no_support():
    names = ["benign", "a", "b"]
    p = np.eye(3)[[0, 1]]
    m = m3.score(np.array([0, 1]), p, names, np.array(["benign", "a"]), np.array([False, False]))
    assert m["macro_f1_present"] == 1.0 and m["macro_f1"] == pytest.approx(2 / 3) and m["benign_fpr"] == 0.0


def test_feature_columns_are_the_0_2_0_feature_role_only():
    feats = D.feature_names(D.load_schema("0.2.0"))
    assert "icmp_type" in feats and len(feats) == 27
    check_features(feats, D.load_schema("0.2.0"))


@pytest.mark.skipif(not (REPO_ROOT / "dataset/processed").exists(), reason="flows not extracted")
def test_device_split_is_disjoint_and_no_capture_row_is_in_two_splits():
    cfg = m3.load("experiments/configs/m3_baselines.json")
    for path in cfg["splits"].values():
        data = m3.prepare_identity(cfg, path)
        keys = [set(zip(s["flows"].exp_id, s["flows"].flow_id)) for s in data["splits"].values()]
        assert all(keys) and not (keys[0] & keys[1]) and not (keys[0] & keys[2]) and not (keys[1] & keys[2])
        if "device" in path:
            tr, te = data["splits"]["train"]["flows"], data["splits"]["test"]["flows"]
            assert set(te.device_id) == {"smart-plug-01"} and "smart-plug-01" not in set(tr.device_id)
