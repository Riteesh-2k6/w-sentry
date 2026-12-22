"""Guards of the confirmatory H1a' run (protocol experiments/configs/m3_tcn_h1a_protocol.md).
Run: <venv>/python -m pytest models/tests/test_m3_h1a.py -q"""
import copy
import json

import numpy as np
import pytest
from sklearn.preprocessing import StandardScaler

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.tcn import h1a, m3, train

CFG = load_config(REPO_ROOT / "experiments/configs/m3_tcn_h1a.json")
SPLIT = json.loads((REPO_ROOT / CFG["data"]["split"]).read_text())


@pytest.mark.parametrize("representation", ["timebins", "flows"])
def test_one_unresolved_test_placeholder_refuses_to_train(tmp_path, representation):
    split = copy.deepcopy(SPLIT)
    split["splits"]["test"]["exp_ids"] = SPLIT["splits"]["val"]["exp_ids"][:1] + ["UNRESOLVED:flood_tcp:s17"]
    (tmp_path / "s.json").write_text(json.dumps(split))
    _, _, cfg = next(m3.runs(CFG))
    cfg["data"].update(split=str(tmp_path / "s.json"), representation=representation, flow_schema="0.2.0")
    with pytest.raises(ValueError, match="unresolved.*flood_tcp"):
        m3.prepare(cfg)


def test_parts_are_disjoint_by_capture_and_device():
    pairs = {}
    for name, part in SPLIT["splits"].items():
        assert part["device_ids"] is None, "whole captures only"
        assert len(part["exp_ids"]) == len(set(part["exp_ids"]))
        pairs[name] = [(e, d["device_id"]) for e in part["exp_ids"]
                       for d in ([{"device_id": "*"}] if D.is_placeholder(e) else D.load_manifest(e)["devices"])]
    assert [len(SPLIT["splits"][p]["exp_ids"]) for p in ("train", "val", "test")] == [16, 7, 8]
    D.check_disjoint(pairs)


def test_validation_families_are_in_train():
    fam = lambda part: {D.load_manifest(e)["attack_family"] for e in SPLIT["splits"][part]["exp_ids"]}
    assert fam("val") <= fam("train") and len(fam("val")) == 6


def test_config_is_e_m3_tcn_1_except_split_and_early_stopping():
    ref = load_config(REPO_ROOT / "experiments/configs/m3_tcn_1_capture.json")
    assert CFG["model"] == ref["model"] and CFG["seeds"] == ref["seeds"] and CFG["tasks"] == ref["tasks"]
    assert {**CFG["data"], "split": 0} == {**ref["data"], "split": 0}
    assert CFG["train"] == {**ref["train"], "patience": 25, "early_stopping": "val_macro_f1"}


def manifests(folder, drop=(), extra=()):
    for fam in [f for f in h1a.FAMILIES if f not in drop] + list(extra):
        i = len(list(folder.glob("*.json")))
        m = {"exp_id": f"exp_{i}_{fam}", "attack_family": fam, "generator_config": {"ATTACK_SEED": "17"},
             "label_windows": [] if fam == "none" else [{"attacker_ip": "10.10.1.66"}]}
        (folder / f"{m['exp_id']}.json").write_text(json.dumps(m))
    (folder / "exp_other.json").write_text(json.dumps({"exp_id": "exp_other", "attack_family": "flood_tcp", "generator_config": {"ATTACK_SEED": "13"}}))
    return folder


def placeholders():
    s = copy.deepcopy(SPLIT)
    s["splits"]["test"]["exp_ids"] = [f"UNRESOLVED:{f}:s17" for f in h1a.FAMILIES]
    return s


def test_resolver_takes_exactly_one_seed_17_capture_per_family(tmp_path):
    out = h1a.resolve(placeholders(), manifests(tmp_path))
    assert [e.split("_", 2)[2] for e in out["splits"]["test"]["exp_ids"]] == h1a.FAMILIES
    assert out["splits"]["train"] == SPLIT["splits"]["train"] and out["splits"]["val"] == SPLIT["splits"]["val"]


def test_resolver_refuses_missing_or_repeated_families(tmp_path):
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    with pytest.raises(ValueError, match="scan_host"):
        h1a.resolve(placeholders(), manifests(tmp_path / "a", drop=["scan_host"]))
    b = manifests(tmp_path / "b", extra=["flood_udp"])
    with pytest.raises(ValueError, match="flood_udp"):
        h1a.resolve(placeholders(), b)
    assert "exp_8_flood_udp" in h1a.resolve(placeholders(), b, exclude=["exp_2_flood_udp"])["splits"]["test"]["exp_ids"]


def test_early_stopping_keeps_the_epoch_with_the_best_validation_macro_f1(monkeypatch, tmp_path):
    rng = np.random.default_rng(0)

    def part(n):
        y = (rng.random(n) < 0.3).astype(int)
        X = rng.normal(size=(n, 8, 3)).astype(np.float32)
        X[:, -1, 0] += 2 * y
        return {"X": X, "y": y, "bin": y, "dev": np.zeros(n, int), "device": np.array(["d"] * n), "exp": np.array(["e"] * n), "counts": {"bins": {}, "windows": {}}}
    data = {"features": ["a", "b", "active"], "labels": ["benign", "x"], "devices": {}, "scaler": StandardScaler().fit(np.eye(2)),
            "window": {"n": 8, "stride": 1}, "splits": {"train": part(200), "val": part(80), "test": part(0)}}
    seen = {}
    monkeypatch.setattr(train, "checkpoint_dir", lambda *a: tmp_path)
    monkeypatch.setattr(train, "write_results", lambda cfg, d, name, metrics, ckpt, extra: seen.update(extra, metrics=metrics))
    for task in ("binary", "multiclass"):
        cfg = {"seed": 0, "model": {**CFG["model"], "task": task}, "train": {**CFG["train"], "epochs": 40, "patience": 4, "batch_size": 32}}
        train.main(cfg, data)
        f1 = [h["val_macro_f1"] for h in seen["history"]]
        assert seen["best_epoch"] == int(np.argmax(f1)), "earliest epoch on a tie"
        assert np.isclose(seen["metrics"]["val"]["macro_f1_present"], max(f1)), "the kept weights are those of the best epoch"
        assert seen["epochs_run"] == min(40, seen["best_epoch"] + 1 + 4)
        assert seen["metrics"]["test"] == {"n": 0}
