import copy
import json

import numpy as np
import pandas as pd
import pytest

from models.novelty import p5


def by_set(classifier=(0.9, 0.9), fpr=(0.01, 0.01), recall=(0.9, 0.9)):
    return {n: {"classifier": {"fpr": {"mean": c}}, "profile": {"fpr": {"mean": f}, "recall": {"mean": r}}} for n, c, f, r in zip(("P5-37", "P5-41"), classifier, fpr, recall)}


@pytest.mark.parametrize("kw, want", [
    ({}, "supported"),
    ({"classifier": (0.9, 0.19)}, "inconclusive"),
    ({"classifier": (0.1, 0.1), "fpr": (0.2, 0.2)}, "inconclusive"),  # the premise comes first
    ({"classifier": (0.20, 0.20), "fpr": (0.05, 0.05), "recall": (0.70, 0.70)}, "supported"),
    ({"fpr": (0.01, 0.051)}, "mixed, not supported"),
    ({"recall": (0.69, 0.69)}, "not supported"),
    ({"recall": (None, 0.9)}, "mixed, not supported"),
])
def test_verdict(kw, want):
    assert p5.verdict(by_set(**kw))["verdict"] == want


MANIFEST = {"exp_id": "exp_20261224T090000Z_p5_s37_flood_tcp_r1", "attack_family": "flood_tcp", "capture_set": "P5-37", "requested_duration_s": 450,
            "capture": {"first_packet_ts": 1000.0, "last_packet_ts": 1470.0, "containers_stop_ts": 1455.0},
            "label_windows": [{"start_ts": 1341.0, "end_ts": 1361.0, "attacker_ip": "10.10.1.12", "source": "attacker_log", "declared_offset_s": [340, 360]}],
            "devices": [{"device_id": f"smart-plug-0{i}", "ip": f"10.10.1.{x}"} for i, x in ((1, 12), (2, 13), (3, 16))]}


def test_a_good_manifest_passes():
    p5.check_manifest(MANIFEST, "P5-37")


@pytest.mark.parametrize("path, value", [
    (("capture_set",), "P5-41"), (("smoke",), True), (("requested_duration_s",), 150), (("capture", "containers_stop_ts"), None), (("capture", "containers_stop_ts"), 1300.0),
    (("capture", "containers_stop_ts"), 1000.0 + 450 + 121), (("label_windows",), []), (("label_windows", 0, "end_ts"), 1456.0), (("label_windows", 0, "attacker_ip"), "10.10.1.16"), (("devices", 2, "device_id"), "camera-01"),
    (("capture", "last_packet_ts"), 1449.0), (("label_windows", 0, "source"), "declared_offsets"), (("label_windows", 0, "declared_offset_s"), [60, 80]), (("label_windows", 0, "end_ts"), 1367.0),
])
def test_a_wrong_manifest_is_refused(path, value):
    m = copy.deepcopy(MANIFEST)
    at = m
    for k in path[:-1]:
        at = at[k]
    at[path[-1]] = value
    with pytest.raises(ValueError):
        p5.check_manifest(m, "P5-37")


def units():
    """One capture of the target: 1 watched, 4 judged benign, 2 attack units, then 2 units in the recorder's tail."""
    n = 9
    t = pd.DataFrame({"exp_id": "e", "device_id": p5.TARGET, "k": range(n), "capture_family": "flood_tcp", "family": ["benign"] * 5 + ["flood_tcp"] * 2 + ["benign"] * 2, "ts": 100.0 + 2 * np.arange(n), "after_stop": [False] * 7 + [True] * 2,
                      "watch": [True] + [False] * 8, "judged": [False] + [True] * 8, "profile_score": [np.nan, 0, 0.5, 0.6, 0, 9, 0, 9, 9], "set": ""})
    for m in p5.MODELS:
        for s in p5.p4.SEEDS:
            t[f"{m}_s{s}"] = [1.0] * 6 + [0.0] + [1.0] * 2
    return t


def test_rates_leave_out_the_observation_time_and_the_tail(monkeypatch):
    monkeypatch.setattr(p5.D, "load_manifest", lambda e: {"label_windows": [{"start_ts": 110.5}]})
    r = p5.rates(units(), 0.5)
    assert r["profile"]["fpr"] == {"mean": 0.25, "by_seed": [0.25], "units": 4}  # 0.5 is not above the threshold
    assert r["profile"]["fpr_with_tail"]["mean"] == 0.5
    assert r["classifier"]["fpr"]["mean"] == 1 and r["classifier"]["fpr_inside_observation"][p5.TARGET]["units"] == 1
    assert r["both"]["fpr"]["mean"] == 0.25 and r["both"]["recall"]["mean"] == 0.5
    assert r["profile"]["recall"] == {"mean": 0.5, "by_seed": [0.5], "units": 2}
    assert r["profile"]["attacks"]["list"][0]["seconds_to_first_flag"] == [1.5]
    assert r["benign_share_not_judged"][p5.TARGET] == 0.2


def test_an_attack_unit_without_a_decision_is_missed(monkeypatch):
    monkeypatch.setattr(p5.D, "load_manifest", lambda e: {"label_windows": [{"start_ts": 110.5}]})
    t = units()
    t.loc[5, ["judged", "profile_score"]] = [False, np.nan]
    assert p5.rates(t, 0.5)["profile"]["recall"] == {"mean": 0.0, "by_seed": [0.0], "units": 2}


@pytest.mark.parametrize("change, ok", [({}, True), ({"generator_config": {"ATTACK_SEED": "137", "PLUG_SEED": "2"}}, False), ({"git": {"dirty": True}}, False), ({"devices": []}, False)])
def test_a_capture_must_match_its_scenario_file(monkeypatch, tmp_path, change, ok):
    m = {"exp_id": "e", "scenario_id": "x", "devices": [1], "generator_config": {"ATTACK_SEED": "137", "PLUG_SEED": "1"}, "attack_family": "flood_tcp", "capture_set": "P5-37", "git": {"dirty": False}}
    (tmp_path / "testbed/scenarios").mkdir(parents=True)
    (tmp_path / "testbed/scenarios/x.json").write_text(json.dumps({**m, "env": m["generator_config"]}))
    monkeypatch.setattr(p5, "REPO_ROOT", tmp_path)
    if ok:
        p5.check_scenario({**m, **change})
    else:
        with pytest.raises(ValueError):
            p5.check_scenario({**m, **change})


def test_table_cuts_at_the_stop_and_scores_only_plugs(monkeypatch):
    """Two devices, 5 bins: the bin that ends exactly at the stop still counts, the next one does not."""
    n, u = 5, pd.DataFrame([(d, k) for d in ("broker", p5.TARGET) for k in range(5)], columns=["device_id", "k"]).assign(exp_id="e", family="benign")
    X = np.zeros((2 * n, len(p5.P.FEATURES)))
    X[n + 4] = 5
    monkeypatch.setattr(p5.dev, "table", lambda ids: (u, X, np.tile(100.0 + 2 * np.arange(n), 2)))
    monkeypatch.setattr(p5.m3, "bins", lambda e, b: ([{"fwd_pkts": 1, "bwd_pkts": 0}] * 2 * n, None))
    monkeypatch.setattr(p5.D, "load_manifest", lambda e: {"attack_family": "none", "capture": {"containers_stop_ts": 108.0}})
    monkeypatch.setattr(p5.p4, "observed", lambda rows, n=2: (np.arange(5) < 2, np.arange(5) > 2))
    t = p5.table(["e"])
    assert t.after_stop.tolist() == [False] * 4 + [True] + [False] * 4 + [True]
    assert not t.judged[:n].any() and t.judged[n:].tolist() == [False] * 3 + [True] * 2
    assert t.profile_score.notna().tolist() == [False] * (n + 3) + [True] * 2 and t.profile_score.iloc[-1] > t.profile_score.iloc[-2] == 0


def test_a_commit_of_manifests_is_the_same_recorder_but_a_change_of_code_is_not():
    """843c502 changed the recorder, a5362ca only documents."""
    assert p5.recorded_with("843c502") == p5.recorded_with("a5362ca") != p5.recorded_with("dcbe2d0")
