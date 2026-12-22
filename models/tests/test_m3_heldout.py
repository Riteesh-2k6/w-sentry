"""Held-out splits of E-M3-CMP-3: test captures and the held-out device or family are absent from train and validation."""
import copy
import json

import numpy as np
import pytest

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import heldout as H, m3
from models.tests.test_m3_compare import fake_models

FILES = {p.stem[len("heldout_"):]: json.loads(p.read_text()) for p in sorted((REPO_ROOT / "experiments/splits").glob("heldout_*.json"))}
have = all((REPO_ROOT / "dataset/processed" / e / "flows.csv").exists() and (REPO_ROOT / D.load_manifest(e)["pcap"]["path"]).exists() for e in H.base()["train"])


def test_every_held_out_split_is_written_as_built():
    assert FILES == H.build_splits() and len(FILES) == 12


@pytest.mark.parametrize("name", FILES)
def test_test_captures_and_held_out_group_are_absent_from_train_and_val(name):
    s, held = FILES[name]["splits"], FILES[name]["held_out"]
    seen = s["train"]["exp_ids"] + s["val"]["exp_ids"]
    assert not set(seen) & set(s["test"]["exp_ids"]) and len(seen) == len(set(seen))
    assert set(H.base()["test"]) <= set(s["test"]["exp_ids"])
    if "family" in held:
        assert all(D.load_manifest(e)["attack_family"] != held["family"] for e in seen)
        assert any(D.load_manifest(e)["attack_family"] == held["family"] for e in s["test"]["exp_ids"])
    elif not held.get("reference"):
        assert held["device"] not in s["train"]["device_ids"] + s["val"]["device_ids"] and s["test"]["device_ids"] == [held["device"]]
        ref = FILES.get(name + "_ref")
        if ref:  # the pair differs in the device's rows only
            assert all(ref["splits"][p]["exp_ids"] == s[p]["exp_ids"] and ref["splits"][p]["device_ids"] is None for p in ("train", "val"))


def test_a_leaking_split_is_refused():
    fam, dev = copy.deepcopy(FILES["family_flood_udp"]), copy.deepcopy(FILES["device_smart-plug-01"])
    fam["splits"]["val"]["exp_ids"].append(next(e for e in H.base()["train"] if "flood_udp" in e))
    with pytest.raises(ValueError):
        H.assert_leak_free(fam)
    dev["splits"]["train"]["device_ids"] = None
    with pytest.raises(ValueError, match="smart-plug-01 is in train"):
        H.assert_leak_free(dev)
    # the old device split: same captures in train and test
    old = json.loads((REPO_ROOT / "experiments/splits/identity_phase3b_device_held_out.json").read_text())
    with pytest.raises(ValueError, match="two parts"):
        H.assert_leak_free({**old, "held_out": {"device": "smart-plug-01"}})


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
@pytest.mark.parametrize("model", ["tcn_2s", "tcn_flow8"])
def test_loaded_rows_hold_nothing_that_is_held_out(model):
    name = "device_plc-poller-01"
    cfg = H.split_cfg(H.all_models(), name)
    data = D.prepare({"data": m3.run_cfg(cfg, model, "binary", 0)["data"]})
    H.assert_rows_leak_free(FILES[name], data)
    other = {**FILES[name], "held_out": {"device": "smart-plug-01"}}
    with pytest.raises(ValueError, match="held-out rows"):
        H.assert_rows_leak_free(other, data)


def test_reading_rule():
    assert [H.reading(*x) for x in ((1, 0, 9), (.8, .05, 10), (.9, .06, 10), (.5, 0, 10), (.2, .9, 10))] == ["too few units", "found", "flagged with everything else", "partly", "missed"]


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
def test_predicted_classes_are_mapped_to_the_full_label_list():
    """A model without the held-out family has shorter labels; its class 1 must not become the full list's class 1."""
    icmp = "exp_20261222T043017Z_attack_flood_icmp_v3"
    cfg = load_config(m3.CONFIG)
    frozen, full = fake_models(cfg, icmp, "scan_port"), ["benign", "flood_icmp", "scan_port"]
    u, raw, _ = m3.evaluate_set(cfg, frozen, [icmp])
    _, got = H.predictions(cfg, frozen, [icmp], full)
    for (m, t, s), p in raw.items():
        want = np.where(p == 1, 2, p) if t == "multiclass" else p
        assert np.array_equal(got[m, t, s], want)
    fam = u.family.map(full.index).values
    r = H.measure([np.zeros(len(u), int), np.ones(len(u), int)], fam, np.ones(len(u), bool), fam > 0, full, "binary")
    assert r["recall"]["values"] == [0, 1] and r["fpr"]["values"] == [0, 1]
