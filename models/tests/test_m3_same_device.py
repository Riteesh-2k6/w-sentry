"""Condition D scorer (E-M3-CMP-4): registered pairs only, host units, the verdict rule, one all-or-nothing scoring."""
import json

import numpy as np
import pandas as pd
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
                target = ",".join([S.SWEEP] * (f == "scan_host") + [base[S.TARGETS.get((f, d), ("broker", None))[0]] + "/32" * (f == "scan_host")])
                made[e] = {"requested_duration_s": 140, "capture": {"first_packet_ts": 1.0, "last_packet_ts": 161.0}, "exp_id": e, "attack_family": f, "condition": "D", "capture_set": name, "generator_config": {"SENSOR_SEED": f"{seed}1"},
                           "devices": [{"device_id": x, "ip": i, "role": "x"} for x, i in base.items()],
                           "label_windows": [{"attacker_ip": base[d], "label": f, "start_ts": 1.0, "end_ts": 2.0, "target_ip": target, "attacker_port_range": [1024, 32767]}]}
    monkeypatch.setattr(D, "load_manifest", lambda e: made[e] if e in made else real(e))
    return sets, made


@pytest.mark.parametrize("change,why", [
    (lambda m: m["label_windows"][0].update(attacker_ip="10.10.1.31"), "not the registered pair"),
    (lambda m: m["label_windows"][0].update(attacker_ip="10.10.1.66"), "no inventory device"),
    (lambda m: m["devices"].append({"device_id": "attacker-01", "ip": "10.10.1.66", "role": "attacker"}), "without the attacker"),
    (lambda m: m["generator_config"].update(SENSOR_SEED="231"), "device seed 231"),
    (lambda m: m["label_windows"][0].pop("attacker_port_range"), "attacker_port_range"),
    (lambda m: m["label_windows"][0].update(target_ip="10.10.1.21"), "the protocol says"),
    (lambda m: m["capture"].update(last_packet_ts=202.0), "spans 201.0 s"),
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
    assert sum(res["benign_units_by_phase"].values()) == res["units"]["host_new"][D.BENIGN] and res["benign_units_by_phase"]["just_after"] == 8  # 16 s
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


def test_targets_are_those_of_the_protocol_table():
    text = (REPO_ROOT / "experiments/configs/m3_same_device_protocol.md").read_text(encoding="utf-8")
    rows = {(c[0], c[1], c[4]): c[2] for c in ([x.strip() for x in l.strip("|").split("|")] for l in text.splitlines() if l.startswith("| ") and l.count("|") == 6)
            if c[1] in S.HOSTS}
    pairs = {**{(f, d, "new"): None for f, d in S.NEW.items()}, **{(f, d, "control"): None for f, d in S.CONTROL.items()}}
    assert set(rows) == set(pairs)
    for (f, d, _), said in rows.items():
        dev, ports = S.TARGETS.get((f, d), ("broker", None))
        want = {"flood_tcp": f"{dev}, port 502", "scan_port": f"{dev}, ports 400-599"}[f] if dev == "plc-01" else f"broker, port {ports.start}" if ports else "broker"
        assert said == (f"{S.SWEEP} and broker" if f == "scan_host" else want)
        assert not ports or f"{ports.start}" in said


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
def test_workload_counts_packets_not_flow_totals(monkeypatch):
    """Against tshark-like counting by hand: packets between the plug and its peers that are not the flood."""
    m = D.load_manifest(PLUG)
    w, seen = m["label_windows"][0], []
    f = pd.read_csv(REPO_ROOT / "dataset/processed" / PLUG / "flows_labelled.csv")
    attack = set(f.flow_id[f.label == "attack"])
    assert (f.start_ts[(f.device_id == "smart-plug-01") & (f.label == "benign")] < w["start_ts"]).any()
    for ts, fid, *_ in S.timebins.packets(REPO_ROOT / m["pcap"]["path"]):
        if fid not in attack and f.device_id[f.flow_id == fid].item() == "smart-plug-01" and w["start_ts"] <= ts <= w["end_ts"]:
            seen.append(ts)
    assert S.workload(PLUG)["benign_pps_in_window"] == pytest.approx(len(seen) / (w["end_ts"] - w["start_ts"]))
    monkeypatch.setitem(S.TARGETS, ("flood_tcp", "smart-plug-01"), ("broker", range(502, 503)))
    with pytest.raises(ValueError, match="TCP ports \\[1883\\]"):
        S.workload(PLUG)


def test_scoring_waits_for_the_campaign_and_keeps_both_decision_rules(monkeypatch, tmp_path):
    sets, _ = fake_sets(monkeypatch)
    (tmp_path / "sets.json").write_text(json.dumps(sets))
    calls = []

    def score(cfg, frozen, seven, new, control, rule="max"):
        calls.append(rule)
        return {**made_result(.95, .01), "rule": rule}, pd.DataFrame({"k": [0]}), {("tcn_2s", "binary", 0): np.array([rule == "last"], int)}
    for obj, name, f in ((S, "SETS", tmp_path / "sets.json"), (m3, "RESULTS", tmp_path), (S, "score_condition", score), (S, "preflight", lambda c, e: calls.append("preflight")),
                         (S.logreg, "nine", lambda: ({}, {}, [])), (m3, "intensities", lambda ids: {})):
        monkeypatch.setattr(obj, name, f)
    with pytest.raises(SystemExit, match="campaign"):
        S.score()
    assert calls == []
    (tmp_path / "E-M3-CMP-2").mkdir()
    for n in ("A19", "A23"):
        pd.DataFrame({"device_id": S.HOSTS, **{f"tcn_2s|binary|s{s}": [0, 1, 0] for s in range(3)}}).to_csv(tmp_path / f"E-M3-CMP-2/units_{n}.csv.gz", index=False)
    S.score()
    out = tmp_path / "E-M3-CMP-4"
    summary = json.loads((out / "summary.json").read_text())
    assert calls == ["preflight", "max", "last", "max", "last"] and summary["host_fpr_in_condition_A"]["A19"][S.HOSTS[1]]["mean"] == 1
    assert summary["added_later_without_verdict"] == list(S.ADDED) and set(summary["verdicts"]) == {*S.HYPOTHESES, "condition_D"}
    for n in ("D19", "D23"):
        assert json.loads((out / f"sensitivity_last_output/metrics_{n}.json").read_text())["rule"] == "last"
        a, b = (pd.read_csv(p / f"units_{n}.csv.gz")["tcn_2s|binary|s0"][0] for p in (out, out / "sensitivity_last_output"))
        assert (a, b) == (0, 1)
    with pytest.raises(SystemExit, match="scored already"):
        S.score()
