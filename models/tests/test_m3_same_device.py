"""Condition D scorer (E-M3-CMP-4): registered pairs only, host units, the verdict rule, one all-or-nothing scoring."""
import json

import numpy as np
import pytest

from models.common import data as D
from models.common.config import REPO_ROOT, load_config
from models.compare import m3, m3_same_device as S
from models.tests.test_m3_compare import fake_models

PLUG = "exp_20261222T041209Z_attack_from_plug_to_broker"  # a phase-3 capture with an attacking device; stands in for condition D
have = (REPO_ROOT / "dataset/processed" / PLUG / "flows_labelled.csv").exists() and (REPO_ROOT / "dataset/raw" / PLUG / f"{PLUG}.pcap").exists()


def fake_sets(monkeypatch):
    real, base, made, sets = D.load_manifest, m3.base_devices(), {}, {}
    for seed in (19, 23):
        name = f"D{seed}"
        sets[name] = {"condition": "D", "seed": seed, "new": [f"{name}_{f}" for f in S.NEW], "control": [f"{name}_{f}_control" for f in S.CONTROL]}
        for part, pairs in (("new", S.NEW), ("control", S.CONTROL)):
            for e, (f, d) in zip(sets[name][part], pairs.items()):
                made[e] = {"exp_id": e, "attack_family": f, "condition": "D", "capture_set": name, "generator_config": {"SENSOR_SEED": f"{seed}1"},
                           "devices": [{"device_id": x, "ip": i, "role": "x"} for x, i in base.items()],
                           "label_windows": [{"attacker_ip": base[d], "label": f, "start_ts": 1.0, "end_ts": 2.0, "attacker_port_range": [1024, 32767]}]}
    monkeypatch.setattr(D, "load_manifest", lambda e: made[e] if e in made else real(e))
    return sets, made


@pytest.mark.parametrize("change,why", [
    (lambda m: m["label_windows"][0].update(attacker_ip="10.10.1.31"), "not the registered pair"),
    (lambda m: m["label_windows"][0].update(attacker_ip="10.10.1.66"), "no inventory device"),
    (lambda m: m["devices"].append({"device_id": "attacker-01", "ip": "10.10.1.66", "role": "attacker"}), "without the attacker"),
    (lambda m: m["generator_config"].update(SENSOR_SEED="231"), "device seed 231"),
    (lambda m: m["label_windows"][0].pop("attacker_port_range"), "attacker_port_range"),
    (lambda m: m.update(smoke=True), "smoke"),
    (lambda m: m.update(capture_set="D23"), "set D23")])
def test_only_registered_captures_pass(monkeypatch, change, why):
    sets, made = fake_sets(monkeypatch)
    S.check_sets(sets)
    change(made["D19_flood_udp"])
    with pytest.raises(ValueError, match=why):
        S.check_sets(sets)


def test_new_pairs_are_not_in_training():
    s = json.loads((REPO_ROOT / "experiments/splits/identity_phase3b_h1a.json").read_text())["splits"]
    known = {(m["attack_family"], S.host_of(m)) for m in map(D.load_manifest, s["train"]["exp_ids"] + s["val"]["exp_ids"]) if m["label_windows"]}
    assert not known & set(S.NEW.items()) and set(S.CONTROL.items()) <= known and set(S.NEW) == set(m3.h1a.FAMILIES) - {"none"}


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
def test_host_units_and_phases():
    cfg = load_config(m3.CONFIG)
    frozen = fake_models(cfg, PLUG, "flood_tcp")
    res, u, pred = S.score_condition(cfg, frozen, None, [PLUG], [])
    host = u[u.device_id == "smart-plug-01"]
    assert res["units"]["host_new"] == {D.BENIGN: int((host.family == D.BENIGN).sum()), "flood_tcp": 6} and S.workload(PLUG)["benign_flows_started_in_window"] > 0
    assert sum(res["benign_units_by_phase"].values()) == res["units"]["host_new"][D.BENIGN] and res["benign_units_by_phase"]["just_after"] == S.WINDOW - 1
    fp = res["false_positives_by_phase"]["binary"]["tcn_2s"]["s0"]
    p = pred["tcn_2s", "binary", 0][host.index]
    assert sum(fp.values()) == int(((p > 0) & (host.family == D.BENIGN).values).sum())
    assert res["recall_by_pair"]["flood_tcp from smart-plug-01"]["n"] == 6


def made_result(f1, fpr):
    cell = {f"s{i}": {"macro_f1_present": f1, "fpr_benign": fpr} for i in range(3)}
    return {"metrics": {k: {t: {"tcn_2s": cell} for t in ("binary", "multiclass")} for k in ("host_new", "host_new_temp-sensor-01")}}


def test_condition_d_needs_detection_and_a_spared_host():
    good, noisy, blind = made_result(.95, .01), made_result(.95, .03), made_result(.70, .0)
    assert S.verdicts({"D19": good, "D23": good})["condition_D"] == "passed"
    for other in (noisy, blind):
        assert S.verdicts({"D19": good, "D23": other})["condition_D"] == "not passed"
    v = S.verdicts({"D19": good, "D23": noisy})
    assert v["HD2"]["verdict"] == "mixed" and v["HD4"]["verdict"] == "supported in both sets" and v["HD2"]["capture_set_abs_difference"]["value"] == pytest.approx(.02)
