"""TCN adapter with a small random checkpoint: refusals, abstentions and equality with the training windows. Needs torch.
Run: python -m pytest gateway/tests/test_adapter.py"""
import json
import sys
from pathlib import Path

import pytest

for _m in ("numpy", "pandas", "torch"):  # the engine and its tests are stdlib only; without the models venv only this file is skipped
    pytest.importorskip(_m)
import numpy as np  # noqa: E402
import torch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "gateway")]
from inference.tcn_adapter import CheckpointMismatch, SCHEMA_VERSION, TcnAdapter  # noqa: E402
from models.common.data import bin_windows  # noqa: E402
from models.common.results import sha256  # noqa: E402
from models.tcn.model import TCN  # noqa: E402
from monitoring import replay_captures as rc  # noqa: E402
from policy.engine import PolicyEngine  # noqa: E402
import timebins  # noqa: E402

FEATS, LABELS, T0 = timebins.FEATURES, ["benign", "flood_tcp", "scan_port"], 1797939000.0


def make(tmp_path, task="multiclass", ck_over=None, reg_over=None):
    torch.manual_seed(0)
    mc = {"channels": [4, 4], "kernel_size": 3, "dropout": 0.0, "task": task}
    net = TCN(len(FEATS) + 1, mc["channels"], 3, 0.0, 1 if task == "binary" else len(LABELS))
    rng = np.random.default_rng(0)
    ck = {"state_dict": net.state_dict(), "config": {"model": mc, "data": {"representation": "timebins", "bin_s": 2, "window_n": 8}}, "features": FEATS + ["active"],
          "labels": LABELS, "devices": {"plc-01": 1, "temp-sensor-01": 2}, "scaler_mean": rng.uniform(0, 5, len(FEATS)).tolist(), "scaler_scale": rng.uniform(1, 9, len(FEATS)).tolist(), **(ck_over or {})}
    pt = tmp_path / "m.pt"
    torch.save(ck, pt)
    reg_over = dict(reg_over or {})
    data = {"features": FEATS + ["active"], "labels": LABELS, "window": {"n": 8, "stride": 1, "bin_s": 2}, **reg_over.pop("data", {})}
    reg = {"exp_id": "E-X", "model": "m_s0", "schema_version": SCHEMA_VERSION, "checkpoint": {"sha256": sha256(pt)},
           "data": data, **reg_over}
    (tmp_path / "metrics.json").write_text(json.dumps(reg))
    return tmp_path / "metrics.json", pt


def rows(n=20, dev="plc-01", seed=1, empty=(3, 4, 12)):
    rng = np.random.default_rng(seed)
    return [{"exp_id": "e", "device_id": dev, "bin_index": i, "bin_start_ts": round(T0 + 2 * i, 6), "active": int(i not in empty), "label": 0, "attack_family": "none",
             **{f: 0 if i in empty else float(rng.integers(0, 50)) for f in FEATS}} for i in range(n)]


@pytest.mark.parametrize("task", ["binary", "multiclass"])
def test_events_equal_the_training_windows(tmp_path, task):
    a = TcnAdapter(*make(tmp_path, task))
    rs = rows()
    evs = [a.push(r) for r in rs]
    X = bin_windows(rs, FEATS, a.scaler, 8, 1)[0]
    with torch.no_grad():
        z = a.net(torch.from_numpy(X))
        want = torch.sigmoid(z[:, 0]) if task == "binary" else 1 - torch.softmax(z, 1)[:, 0]
    for r, e, p in zip(rs, evs, want.tolist()):
        if r["active"]:
            assert abs(e["binary"]["p_attack"] - p) < 1e-6 and "abstain" not in e and ("multiclass" in e) == (task == "multiclass")
        else:
            assert e["abstain"]["reason"] == "no_active_bin_at_end" and "binary" not in e and "multiclass" not in e
    e = evs[10]
    assert e["ts"] == T0 + 22 and e["window"]["start_ts"] == T0 + 6 and e["window"]["active_bins"] == 6 and e["window"]["bins_seen"] == 8
    assert e["model"]["checkpoint_sha256"] == sha256(tmp_path / "m.pt") and e["model"]["id"] == "E-X/m_s0" and e["model"]["schema_version"] == SCHEMA_VERSION
    assert not {"action", "duration_s", "rule"} & set(e)             # the model names no action
    eng = PolicyEngine(inventory={"plc-01": "10.10.1.21"})
    assert all(eng.handle(json.loads(json.dumps(e)))["rule"] != "R-MALFORMED" for e in evs)


def test_scaler_is_the_sklearn_one_from_training(tmp_path):
    from sklearn.preprocessing import StandardScaler
    F = np.random.default_rng(2).uniform(0, 1000, (50, len(FEATS)))
    sk = StandardScaler().fit(F)
    a = TcnAdapter(*make(tmp_path, ck_over={"scaler_mean": sk.mean_.tolist(), "scaler_scale": sk.scale_.tolist()}))
    assert np.array_equal(a.scaler.transform(F), sk.transform(F))


@pytest.mark.parametrize("ck, reg", [
    ({"features": FEATS[::-1] + ["active"]}, {}), ({"features": FEATS}, {}), ({"features": [FEATS[1], FEATS[0], *FEATS[2:], "active"]}, {}),
    ({"scaler_mean": [0.0]}, {}), ({"scaler_scale": [0.0] * len(FEATS)}, {}), ({"scaler_mean": [float("nan")] * len(FEATS)}, {}),
    ({"labels": ["flood_tcp", "benign", "scan_port"]}, {}),
    ({}, {"checkpoint": {"sha256": "0" * 64}}), ({}, {"schema_version": "timebin 0.0.9"}),
    ({}, {"data": {"window": {"n": 8, "stride": 1, "bin_s": 1}}}),
    ({}, {"data": {"features": [FEATS[1], FEATS[0], *FEATS[2:], "active"]}}),        # the checkpoint fits the schema, the registration does not
    ({}, {"data": {"labels": ["benign", "scan_port", "flood_tcp"]}}), ({"labels": ["benign", "scan_port", "flood_tcp"]}, {}),
    ({"config": {"model": {"channels": [4, 4], "kernel_size": 3, "dropout": 0.0, "task": "multiclass", "device_dim": 4}, "data": {"representation": "timebins", "bin_s": 2, "window_n": 8}}}, {})])
def test_refuses_a_checkpoint_that_does_not_match(tmp_path, ck, reg):
    with pytest.raises(CheckpointMismatch):
        TcnAdapter(*make(tmp_path, ck_over=ck, reg_over=reg))


class Hostile:
    def __init__(self, path):
        self.path = str(path)

    def __reduce__(self):
        return open, (self.path, "w")


def test_checkpoint_cannot_run_code(tmp_path):
    paths = make(tmp_path, ck_over={"extra": Hostile(tmp_path / "ran")})
    with pytest.raises(Exception):
        TcnAdapter(*paths)
    assert not (tmp_path / "ran").exists()


def test_abstains_on_unknown_device_and_bad_input(tmp_path):
    a = TcnAdapter(*make(tmp_path))
    assert {a.push(r)["abstain"]["reason"] for r in rows(dev="camera-07")} == {"unknown_device"}
    assert "camera-07" not in a.history
    for bad in (None, [], "x", 5):                                    # not a row at all
        e = a.push(bad)
        assert e["abstain"]["reason"] == "malformed_input" and e["device_id"] == "unknown" and PolicyEngine().handle(e)["rule"] == "R-MALFORMED"
    good = rows(empty=())
    f = FEATS[0]
    missing = {k: v for k, v in good[9].items() if k != f}
    for bad in ({**good[9], f: float("nan")}, {**good[9], f: float("inf")}, {**good[9], f: "many"}, {**good[9], f: None}, missing,
                {**good[9], "active": 2}, {**good[9], "active": 0}, {**good[9], "bin_index": None}):
        a.history.clear()
        for r in good[:9]:
            a.push(r)
        assert a.push(bad)["abstain"]["reason"] == "malformed_input", bad
        assert a.push(good[10])["window"]["bins_seen"] == 1          # nothing that touched the bad bin is reused
    a.history.clear()
    assert a.push({**good[0], f: 1e300})["abstain"]["reason"] == "non_finite_output"
    ev = a.push({**good[0], "bin_start_ts": float("nan")})
    assert ev["abstain"]["reason"] == "malformed_input" and PolicyEngine().handle(ev)["rule"] == "R-MALFORMED"
    assert a.push({**good[0], "device_id": ["x"]})["abstain"]["reason"] == "unknown_device"


def test_gaps_repeats_and_clock_steps_abstain(tmp_path):
    a = TcnAdapter(*make(tmp_path))
    g = rows(empty=())
    for r in g[:9]:
        a.push(r)
    assert a.push(g[8])["abstain"]["reason"] == "bin_gap"            # repeated bin: refused, history kept
    assert a.push(g[9])["window"]["bins_seen"] == 8
    assert a.push(g[12])["abstain"]["reason"] == "bin_gap"           # hole: start again
    assert a.push(g[13])["window"]["bins_seen"] == 2
    assert a.push({**g[14], "bin_start_ts": g[14]["bin_start_ts"] - 3600})["abstain"]["reason"] == "bin_gap"


def test_captures_of_the_unscored_test_are_refused():
    for e in ("exp_20261222T125135Z_benign_all_devices_v3_s19_a", "exp_20261222T124001Z_attack_syn_flood_v3", "exp_20261222T113031Z_attack_syn_flood_v3_s23", "exp_20261222T113031Z_x_b", "../x"):
        with pytest.raises(PermissionError):
            rc.check_allowed(e)
    for n in ("h1a", "device_held_out"):
        s = json.loads((ROOT / f"experiments/splits/identity_phase3b_{n}.json").read_text())["splits"]
        assert [rc.check_allowed(e) for v in s.values() for e in v["exp_ids"]]
