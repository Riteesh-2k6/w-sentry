"""Smallest checks that fail if the loader, the TCN causality or the metrics break.
Run: .venv/Scripts/python -m pytest models/tests -q   (needs the E001-E003 flows under dataset/processed/)"""
import numpy as np
import pandas as pd
import pytest
import torch

from models.common import data as D
from models.common.metrics import compute_metrics, ece
from models.tcn.model import TCN

E001, E002, E003 = ("exp_20261221T111528Z_benign_all_devices", "exp_20261221T111852Z_attack_syn_flood",
                    "exp_20261221T112217Z_attack_port_scan")
have_data = all((D.REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() for e in (E001, E002, E003))


@pytest.mark.skipif(not have_data, reason="flows.csv for E001-E003 not extracted")
def test_labels_match_registry_counts():
    assert D.load_flows(E001).label.eq("benign").all()
    f2, f3 = D.load_flows(E002), D.load_flows(E003)
    assert (f2.label == "flood_tcp").sum() == 437  # EXPERIMENT_REGISTRY E002
    # E003: 2001 on schema 0.1.0; 2000 on 0.1.1, where the final ACK after a FIN pair joins its flow
    # instead of becoming a one-packet flow (feature-extractor/README.md, "Schema changes").
    assert (f3.label == "scan_port").sum() == 2000  # E003, schema 0.1.1
    assert (f2[f2.label == "flood_tcp"].device_id == "attacker-01").all()
    assert set(f2[f2.label == "benign"].device_id) <= {"temp-sensor-01", "smart-plug-01", "plc-01", "coap-sensor-01", "gateway", "attacker-01"}


SCAN_HOST = "exp_20261221T145833Z_attack_scan_host"  # E-WS1-04: target_ip is "10.10.1.0/24,10.10.2.10/32"


@pytest.mark.skipif(not (D.REPO_ROOT / "dataset/processed" / SCAN_HOST / "flows.csv").exists(), reason="E-WS1-04 flows not extracted")
def test_cidr_target_windows_are_labelled():
    f = D.load_flows(SCAN_HOST)
    assert (f.label == "scan_host").sum() == 254  # E-WS1-04: 253 ARP + 1 ICMP, as label_join.py


def test_windows_are_chronological_per_device_and_never_straddle_splits():
    n = 40
    df = pd.DataFrame({"exp_id": ["a"] * n, "device_id": ["d1"] * 25 + ["d2"] * 15, "flow_id": range(n),
                       "start_ts": np.r_[np.arange(25)[::-1], np.arange(15)] * 1.0, "label": ["benign"] * n})
    X = np.arange(n, dtype=np.float32)[:, None]
    Xw, y, dev, exp, fids = D.build_windows(df, X, 8, 4, pad_short=True)
    for w, d in zip(Xw, dev):
        ts = df.set_index("flow_id").loc[[int(v) for v in w[:, 0] if v or d == "d1"], "start_ts"].values
        assert (np.diff(ts) >= 0).all(), "window not chronological"
    assert set(dev) == {"d1", "d2"} and (exp == "a").all()
    assert len([d for d in dev if d == "d1"]) == (25 - 8) // 4 + 1
    tr = D.select_entry(df, {"exp_id": "a", "from_frac": 0.0, "to_frac": 0.5})
    te = D.select_entry(df, {"exp_id": "a", "from_frac": 0.5, "to_frac": 1.0})
    assert set(tr.flow_id).isdisjoint(te.flow_id) and len(tr) + len(te) == n
    assert tr.start_ts.max() < te.start_ts.min()


def test_short_stream_is_left_padded_once():
    df = pd.DataFrame({"exp_id": ["a"] * 3, "device_id": ["d"] * 3, "flow_id": [0, 1, 2], "start_ts": [0.0, 1.0, 2.0],
                       "label": ["benign", "benign", "scan_port"]})
    Xw, y, *_ = D.build_windows(df, np.ones((3, 2), np.float32), 8, 4, pad_short=True)
    assert Xw.shape == (1, 8, 2) and (Xw[0, :5] == 0).all() and (Xw[0, 5:] == 1).all() and y[0] == "scan_port"


def test_tcn_is_causal_and_static():
    torch.manual_seed(0)
    m = TCN(5, channels=(8, 8), kernel_size=3, n_out=1).eval()
    assert m.receptive_field() == 1 + 2 * 2 * (1 + 2)
    x = torch.randn(2, 16, 5)
    y0 = m(x[:, :8, :])  # output at step 8 must not depend on steps after 8
    x2 = x.clone(); x2[:, 8:, :] += 100
    assert torch.allclose(m(x2[:, :8, :]), y0)
    assert m(x).shape == (2, 1) and m(x[:, :8, :]).shape == (2, 1)


def test_metrics_shapes_and_ece():
    y = np.array([0, 0, 1, 1]); p = np.array([0.1, 0.4, 0.6, 0.9])
    m = compute_metrics(y, (p >= 0.5).astype(int), p, ["benign", "attack"])
    assert m["macro_f1"] == 1.0 and m["pr_auc"] == 1.0 and set(m["per_class_f1"]) == {"benign", "attack"}
    assert abs(ece([0.9, 0.9], [1, 1]) - 0.1) < 1e-9
    assert compute_metrics(np.zeros(3, int), np.zeros(3, int), np.zeros(3), ["benign", "attack"])["roc_auc"] is None
