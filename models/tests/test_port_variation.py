"""E-PORT driver: capture-level splits never share a capture, held-out ports never reach training,
rates are right, and the loader drops excluded features (models/audit/port_variation.py)."""
import json

import numpy as np
import pytest

from models.audit import port_variation as PV
from models.common import data as D

CFG = {"conditions": {"fixed": [1883], "multi": [1883, 8080, 502]},
       "captures": [{"exp_id": f"e{s}_{p}", "seed": s, "attack_port": p} for s in (7, 11, 13) for p in (1883, 8080, 502, 9999, 50000)]}


def test_splits_are_capture_level_and_hold_out_ports():
    for cond, ports in CFG["conditions"].items():
        for seed in (7, 11, 13):
            train, test = PV.split_lists(CFG, cond, seed)
            assert not set(train) & set(test)
            assert all(not t.startswith(f"e{seed}_") for t in train)
            assert {int(t.split("_")[1]) for t in train} == set(ports)  # 9999 / 50000 never trained on
            assert len(test) == 5


def test_rates():
    r = PV.rates([0, 0, 0, 1, 1], [0, 1, 0, 1, 0])
    assert r["fpr"] == pytest.approx(1 / 3) and r["attack_recall"] == 0.5 and r["n_benign"] == 3


cfg_path = D.REPO_ROOT / "experiments/configs/port_variation.json"
have = cfg_path.exists() and all((D.REPO_ROOT / "dataset/processed" / c["exp_id"] / "flows.csv").exists()
                                 for c in json.loads(cfg_path.read_text())["captures"])


@pytest.mark.skipif(not have, reason="E-PORT captures not extracted")
def test_loader_excludes_port_features():
    cfg = json.loads(cfg_path.read_text())
    rc = {"data": {**cfg["data"], "split": "experiments/splits/port_fixed_s7.json", "exclude_features": ["dst_port_category"]}}
    data = D.prepare(rc)
    assert "dst_port_category" not in data["features"] and data["splits"]["train"]["F"].shape[1] == len(data["features"])
    assert np.isfinite(data["splits"]["test"]["F"]).all()
