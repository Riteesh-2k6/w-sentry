"""Loader checks for the time-bin representation (ADR-008).
Run: <venv>/python -m pytest models/tests -q   (the data test needs E000-E003 flows_labelled.csv and PCAPs)"""
import numpy as np
import pytest
from sklearn.preprocessing import StandardScaler

from models.common import data as D

E000 = "exp_20261221T103433Z_benign_temp_sensor"
have_data = all((D.REPO_ROOT / "dataset/processed" / e / "flows_labelled.csv").exists() for e in (
    E000, "exp_20261221T111528Z_benign_all_devices", "exp_20261221T111852Z_attack_syn_flood", "exp_20261221T112217Z_attack_port_scan"))


def rows(dev, acts, labs, exp="e"):
    return [{"exp_id": exp, "device_id": dev, "bin_index": i, "active": a, "label": int(l != "benign"),
             "attack_family": l if l != "benign" else "none", "x": 5.0 * a} for i, (a, l) in enumerate(zip(acts, labs))]


def test_bin_windows_pad_mask_and_labels():
    rs = rows("d1", [1, 0, 1, 1, 0], ["benign", "benign", "flood_tcp", "flood_tcp", "benign"]) + rows("d2", [0, 1], ["benign"] * 2)
    sc = StandardScaler().fit(np.array([[1.0], [3.0]]))  # mean 2, scale 1: an empty bin would scale to -2 if not re-masked
    X, mask, y, dev, exp, last = D.bin_windows(rs, ["x"], sc, n=3, stride=2)
    d1 = dev == "d1"
    assert list(last[d1]) == [0, 2, 4] and list(last[~d1]) == [1], "every stride-th bin ending at the last one"
    assert X.shape == (4, 3, 2) and (mask == X[:, :, -1]).all()
    assert (X[0, :2] == 0).all() and X[0, 2, 1] == 1, "first window: two masked pad bins, then bin 0"
    assert (X[mask == 0] == 0).all(), "empty bins are zeros after scaling"
    assert list(y[d1]) == ["benign", "flood_tcp", "benign"], "label of the last bin"
    _, _, y_any, *_ = D.bin_windows(rs, ["x"], sc, n=3, stride=2, label_mode="any")
    assert list(y_any[d1]) == ["benign", "flood_tcp", "flood_tcp"]


@pytest.mark.skipif(not have_data, reason="flows_labelled.csv / PCAPs for E000-E003 not in dataset/")
def test_prepare_timebins_contract():
    cfg = {"data": {"representation": "timebins", "split": "experiments/splits/example_unseen_family.json",
                    "bin_s": 2.0, "window_n": 8, "window_stride": 1, "label_mode": "last"}}
    data = D.prepare(cfg)
    assert data["features"][-1] == "active" and data["labels"][0] == "benign"
    for name, s in data["splits"].items():
        assert s["X"].shape[1:] == (8, len(data["features"])) and len(s["X"]) == len(s["y"]) == len(s["dev"]) == len(s["mask"])
        assert len(s["X"]) == sum(s["counts"]["bins"].values()), "stride 1: one window per bin"
    assert data["splits"]["train"]["bin"].sum() > 0 and data["splits"]["val"]["bin"].sum() == 0


def test_arp_spoof_labels_no_flow_by_its_addresses():
    w = {"label": "arp_spoof", "attacker_ip": "10.10.1.66", "target_ip": "10.10.1.0/24", "claimed_ip": "10.10.1.254", "start_ts": 0, "end_ts": 9}
    rec, = D.attack_windows({"exp_id": "none", "label_windows": [w]})
    assert not D.pair_matches({"10.10.1.66", "10.10.1.254"}, rec)
    assert D.pair_matches({"10.10.1.66", "10.10.1.254"}, {**rec, "claimed_ip": None})
