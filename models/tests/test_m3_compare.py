"""Matched evaluation unit of E-M3-CMP (protocol m3_independent_protocol.md): mapping, one unit list for all models, verdict rules."""
import numpy as np
import pandas as pd
import pytest
import torch
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from types import SimpleNamespace

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import m3
from models.tcn.model import TCN

ICMP = "exp_20261222T043017Z_attack_flood_icmp_v3"  # a train capture; the flood is one flow
have = (REPO_ROOT / "dataset/processed" / ICMP / "flows_labelled.csv").exists() and (REPO_ROOT / "dataset/raw" / ICMP / f"{ICMP}.pcap").exists()


def test_decide_takes_highest_attack_score_then_latest():
    P = [[.9, .1], [.2, .8], [.2, .8], [.6, .4], [.5, .5]]
    out = m3.decide(4, [0, 0, 0, 2, -1], [0, 1, 2, 0, 0], np.array(P) + [[0, 0], [0, 0], [1e-12, 0], [0, 0], [0, 0]])
    assert out[0].tolist() == [.2 + 1e-12, .8]  # a tie goes to the later output
    assert m3.classes(out).tolist() == [1, -1, 0, -1]  # units 1 and 3 have no output, the unmapped row changes nothing
    assert m3.classes(m3.decide(1, [0, 0], [0, 1], np.array([[.1, .9], [.9, .1]]), "last")).tolist() == [0]
    multi = np.array([[.5, .3, .2], [.4, .1, .5]])
    assert m3.classes(m3.decide(1, [0, 0], [1, 0], multi)).tolist() == [2]
    assert m3.classes(np.array([[.5, .5]])).tolist() == [1]  # threshold is >= 0.5


def test_missing_output_counts_as_benign_and_macro_f1_is_over_present_classes():
    s = m3.scores(np.array([0, 0, 1, 1]), np.array([0, -1, 1, -1]), ["benign", "a", "b"])
    assert s["per_class"]["a"] == {"n": 2, "recall": .5, "precision": 1.0, "f1": 2 / 3} and "b" not in s["per_class"]
    assert s["macro_f1_present"] == pytest.approx((.8 + 2 / 3) / 2) and s["fpr_benign"] == 0


def fake_models(cfg, exp):
    """Untrained TCNs and forests on random labels: the test is about units, not accuracy."""
    labels, out = [D.BENIGN, "flood_icmp"], {}
    u = m3.units([exp])
    for m, spec in cfg["models"].items():
        bin_ = spec["data"]["representation"] == "timebins"
        feats = m3.timebins.FEATURES if bin_ else D.feature_names(D.load_schema("0.2.0"))
        sc = StandardScaler().fit(np.random.default_rng(0).normal(size=(50, len(feats))))
        X, *_ = m3.inputs(spec["data"], spec["model"]["family"], sc, [exp], u)
        for t in cfg["tasks"]:
            for s in cfg["seeds"]:
                f = object.__new__(m3.Frozen)
                f.labels, f.task, f.scaler = labels, t, sc
                torch.manual_seed(s)
                if spec["model"]["family"] == "tcn":
                    f.net = TCN(X.shape[2], [4], 3, 0.0, 1 if t == "binary" else 2).eval()
                else:
                    f.clf = RandomForestClassifier(3, random_state=s).fit(X, np.arange(len(X)) % 2)
                out[m, t, s] = f
    return out


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
def test_every_model_is_scored_on_the_same_units_and_labels():
    cfg = load_config(m3.CONFIG)
    res, u, pred, common, truth = m3.score_set(cfg, fake_models(cfg, ICMP), [ICMP])
    rows, info = m3.bins(ICMP, 2.0)
    assert [tuple(x) for x in u[["device_id", "k", "family"]].values] == [(r["device_id"], r["bin_index"], r["attack_family"] if r["label"] else D.BENIGN) for r in rows]
    assert not u.duplicated(["exp_id", "device_id", "k"]).any() and all(len(p) == len(u) for p in pred.values())
    for view, n in (("common", int(common.sum())), ("all", len(u))):
        for t in cfg["tasks"]:
            supports = {tuple(np.sum(r["confusion_matrix"]["rows_true_cols_pred"], 1)) for m in cfg["models"] for r in res["metrics"][view][t][m].values()}
            assert len(supports) == 1 and sum(next(iter(supports))) == n  # same truth for every model, seed and head
    for m in ("tcn_2s", "tcn_1s", "rf_bin2s", "lgbm_bin2s"):
        assert res["coverage"][m]["n"] == len(u)
    flows = D.load_flows(ICMP, REPO_ROOT, device_rule="initiator")
    want = {(d, int((t - info["first_packet_ts"]) // 2)) for d, t in zip(flows.device_id, flows.end_ts)}
    got = {(d, k) for d, k in u[pred["rf_flow", "binary", 0] >= 0][["device_id", "k"]].values}
    assert got == {x for x in want if x[0] != "unknown"}
    assert set(np.flatnonzero(pred["tcn_flow8", "binary", 0] >= 0)) <= set(np.flatnonzero(pred["rf_flow", "binary", 0] >= 0))
    # 1 s outputs: two per unit (one if the capture ends in the first half), from bins 2k and 2k + 1
    spec = cfg["models"]["tcn_1s"]
    _, unit, last = m3.inputs(spec["data"], "tcn", SimpleNamespace(transform=lambda x: x), [ICMP], u)
    assert (u.k.values[unit] == last // 2).all() and set(np.bincount(unit)) <= {1, 2}


def result(cfg, value):
    one = lambda t, m, s: {"macro_f1_present": value(t, m, s), "fpr_benign": 0.001}
    return {"metrics": {v: {t: {m: {f"s{s}": one(t, m, s) for s in cfg["seeds"]} for m in cfg["models"]} for t in cfg["tasks"]} for v in m3.VIEWS}}


def test_summary_keeps_the_two_variances_apart_and_applies_the_rules():
    cfg = load_config(m3.CONFIG)
    level = {"A19": .95, "A23": .93, "B19": .95, "B23": .85, "C19": .70, "C23": .75}
    results = {k: result(cfg, lambda t, m, s, b=b: b + .01 * (s - 1) + {"rf_flow": .03, "tcn_1s": -.01}.get(m, 0)) for k, b in level.items()}
    out = m3.summarise(cfg, results)
    v = out["variability"]["all/binary/tcn_2s/macro_f1_present"]
    assert v["capture_set"]["n"] == 6 and v["capture_set"]["std_over_all_sets"] == pytest.approx(np.std(list(level.values()), ddof=1))
    assert v["capture_set"]["abs_difference_within_condition"]["B"] == pytest.approx(.1)
    assert v["training_seed"]["n"] == 3 and v["training_seed"]["std_within_set"]["B23"] == pytest.approx(.01)
    primary = {h: x["binary/macro_f1_present"]["verdict"] for h, x in out["frozen_reference"].items()}
    assert primary == {"HA": "supported in both sets", "HB": "mixed", "HC": "not supported"}
    assert out["architecture"]["binary/rf_flow"]["verdict"] == "better than the reference"
    assert out["architecture"]["binary/tcn_1s"]["verdict"] == "no difference shown"
    assert m3.compare_verdict([0] * 6, [1.0], [.9995]) == "tie at ceiling"


def fake_campaign(monkeypatch, b_attacker=("attacker-02", "10.10.1.77")):
    real, made, sets = D.load_manifest, {}, {}
    for c in "ABC":
        for seed in (19, 23):
            net = "10.20" if c == "C" else "10.10"
            att, ip = {"A": ("attacker-01", "10.10.1.66"), "B": b_attacker, "C": ("attacker-01", "10.20.1.66")}[c]
            ids = [f"{c}{seed}_{f}" for f in m3.h1a.FAMILIES]
            sets[f"{c}{seed}"] = {"condition": c, "seed": seed, "exp_ids": ids}
            for e, f in zip(ids, m3.h1a.FAMILIES):
                made[e] = {"exp_id": e, "attack_family": f, "generator_config": {"ATTACK_SEED": str(seed)},
                           "label_windows": [] if f == "none" else [{"attacker_ip": ip}],
                           "devices": [{"device_id": d, "ip": i} for d, i in (("broker", net + ".2.10"), ("gateway", net + ".1.254"), ("temp-sensor-01", net + ".1.11"), (att, ip))]}
    monkeypatch.setattr(D, "load_manifest", lambda e: made[e] if e in made else real(e))
    return sets, made


def test_campaign_sets_are_checked_against_their_condition(monkeypatch):
    sets, made = fake_campaign(monkeypatch)
    m3.check_sets(sets)
    made["C19_none"]["generator_config"]["ATTACK_SEED"] = "23"
    with pytest.raises(ValueError, match="C19_none is not"):
        m3.check_sets(sets)
    sets, _ = fake_campaign(monkeypatch, b_attacker=("attacker-01", "10.10.1.77"))
    with pytest.raises(ValueError, match="condition B"):  # a new address alone is not a new identity
        m3.check_sets(sets)


def test_partial_campaign_is_refused():
    with pytest.raises(ValueError, match="six registered sets"):
        m3.check_sets({"A19": {"condition": "A", "seed": 19, "exp_ids": []}})
