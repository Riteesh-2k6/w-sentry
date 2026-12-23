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


def fake_models(cfg, exp, family="flood_icmp"):
    """Untrained TCNs and forests on random labels: the test is about units, not accuracy."""
    labels, out = [D.BENIGN, family], {}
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


def fake_campaign(monkeypatch):
    """Manifests of a correct campaign; the tests break one thing each."""
    real, base, made, sets = D.load_manifest, m3.base_devices(), {}, {}
    for c in "ABC":
        for seed in (19, 23):
            addr = {d: i.replace("10.10.", "10.20.") if c == "C" else i for d, i in base.items()}
            att, ip = {"A": ("attacker-01", "10.10.1.66"), "B": ("attacker-02", "10.10.1.77"), "C": ("attacker-01", "10.20.1.66")}[c]
            ids = [f"{c}{seed}_{f}" for f in m3.h1a.FAMILIES]
            sets[f"{c}{seed}"] = {"condition": c, "seed": seed, "exp_ids": ids}
            for e, f in zip(ids, m3.h1a.FAMILIES):
                made[e] = {"exp_id": e, "attack_family": f, "generator_config": {"ATTACK_SEED": str(seed)}, "condition": c, "capture_set": f"{c}{seed}",
                           "attacker_identity": {"device_id": att, "ip": ip}, "requested_duration_s": 140, "capture": {"first_packet_ts": 1.0, "last_packet_ts": 201.0},
                           "label_windows": [] if f == "none" else [{"attacker_ip": ip, "label": f, "start_ts": 1.0, "end_ts": 2.0}],
                           "devices": [{"device_id": d, "ip": i, "role": "x"} for d, i in addr.items()] + [{"device_id": att, "ip": ip, "role": "attacker"}]}
    monkeypatch.setattr(D, "load_manifest", lambda e: made[e] if e in made else real(e))
    return sets, made


def drop(m, device):
    m["devices"] = [d for d in m["devices"] if d["device_id"] != device]


def move_attacker(m, dev, ip):
    drop(m, m["attacker_identity"]["device_id"])
    m["devices"].append({"device_id": dev, "ip": ip, "role": "attacker"})
    m["attacker_identity"] = {"device_id": dev, "ip": ip}
    for w in m["label_windows"]:
        w["attacker_ip"] = ip


@pytest.mark.parametrize("exp_id,change,why", [
    ("C19_none", lambda m: m["generator_config"].update(ATTACK_SEED="23"), "seed 23"),
    ("A19_flood_udp", lambda m: m["label_windows"][0].update(attacker_ip="10.10.1.99"), "no inventory device"),
    ("B19_flood_udp", lambda m: move_attacker(m, "attacker-01", "10.10.1.77"), "wrong attacker"),  # a new address is not a new identity
    ("B23_none", lambda m: move_attacker(m, "attacker-01", "10.10.1.66"), "wrong attacker"),  # a benign capture of the wrong attacker
    ("B23_none", lambda m: m.update(attacker_identity={"device_id": "attacker-01", "ip": "10.10.1.66"}), "names 2 attackers"),
    ("A23_scan_host", lambda m: m.update(smoke=True), "smoke"),
    ("A19_flood_icmp", lambda m: m["capture"].update(last_packet_ts=276.1), "spans 275.1 s, requested 140"),  # 173213Z
    ("A19_flood_icmp", lambda m: m.pop("requested_duration_s"), "requested None"),
    ("A23_scan_host", lambda m: m.update(condition="B"), "says condition B"),
    ("A23_scan_host", lambda m: m.update(capture_set="A19"), "set A19"),
    ("C23_scan_port", lambda m: drop(m, "broker"), "missing from the inventory"),
    ("C23_scan_port", lambda m: drop(m, "gateway"), "missing from the inventory"),
    ("C23_scan_port", lambda m: drop(m, "plc-01"), "missing from the inventory"),
    ("C23_scan_port", lambda m: next(d for d in m["devices"] if d["device_id"] == "broker").update(ip="10.10.2.10"), "wrong network"),
    ("A19_none", lambda m: m["label_windows"].append({"attacker_ip": "10.10.1.66", "label": "flood_udp", "start_ts": 1.0, "end_ts": 2.0}), "disagree"),
    ("A19_flood_tcp", lambda m: m["label_windows"][0].pop("end_ts"), "absolute start and end")])
def test_a_capture_that_contradicts_its_set_is_refused(monkeypatch, exp_id, change, why):
    sets, made = fake_campaign(monkeypatch)
    m3.check_sets(sets)
    change(made[exp_id])
    with pytest.raises(ValueError, match=why):
        m3.check_sets(sets)


def test_a_capture_the_registry_rejects_is_refused(monkeypatch, tmp_path):
    sets, _ = fake_campaign(monkeypatch)
    row = "| {} | text | testbed v2, {} | 0.2.0 | none | x | n/a | 19 | m | o | {} | repeated as exp_20261222T174918Z_attack_flood_icmp_v3_s19_a |\n"
    bad = ["exp_20261222T173213Z_attack_flood_icmp_v3_s19_a", "exp_20261222T125754Z_attack_syn_flood_v3_s19_a", "exp_20261221T144703Z_attack_scan_host-01_x"]  # device names carry hyphens
    (tmp_path / "r.md").write_text(row.format("E-WS1-41-fail1", bad[0], "failed") + row.format("E-WS1-39-rej", bad[1], "done") + row.format("E-X", bad[2], "failed")
                                   + row.format("E-WS1-41", "exp_20261222T174918Z_attack_flood_icmp_v3_s19_a", "done"), encoding="utf-8")
    monkeypatch.setattr(m3, "REGISTRY", tmp_path / "r.md")
    assert m3.rejected_captures() == set(bad)
    m3.check_sets(sets)
    monkeypatch.setattr(m3, "rejected_captures", lambda: {"C23_none"})
    with pytest.raises(ValueError, match="rejected"):
        m3.check_sets(sets)


def test_a_rate_on_its_bound_meets_it():
    fpr = m3.from_confusion(np.array([[539, 11], [0, 60]]))["fpr_benign"]
    assert fpr > 0.02 and m3.meets(fpr, 0.02, -1) and not m3.meets(12 / 550, 0.02, -1)
    assert m3.meets(0.9, 0.9, 1) and not m3.meets(0.8999, 0.9, 1)
    cfg = load_config(m3.CONFIG)
    results = {k: result(cfg, lambda t, m, s: .95) for k in ("A19", "A23", "B19", "B23", "C19", "C23")}
    for r in results.values():
        for s in r["metrics"]["all"]["binary"]["tcn_2s"].values():
            s["fpr_benign"] = float(1 - 995 / 1000)  # 0.0050000000000000044 against 0.005
    assert m3.summarise(cfg, results)["frozen_reference"]["HA"]["binary/fpr_benign"]["verdict"] == "supported in both sets"


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
def test_preflight_checks_truth_inputs_and_flows(monkeypatch, tmp_path):
    cfg, real = load_config(m3.CONFIG), D.load_manifest
    rec = m3.check_capture(cfg, ICMP)
    assert rec["units"]["flood_icmp"] == 6 and rec["units_with_output"]["tcn_2s"] == sum(rec["units"].values())
    with pytest.raises(ValueError, match="before the registration"):
        m3.check_capture(cfg, ICMP, m3.REGISTERED)
    m3.verify_flows(ICMP, tmp_path)  # missing files are written, one changed byte is refused
    assert (tmp_path / "flows.csv").read_bytes() == (REPO_ROOT / "dataset/processed" / ICMP / "flows.csv").read_bytes()
    with (tmp_path / "flows.csv").open("ab") as fh:
        fh.write(b" ")
    with pytest.raises(ValueError, match="stale"):
        m3.verify_flows(ICMP, tmp_path)
    monkeypatch.setattr(m3, "verify_flows", lambda e: {})
    for fam, why in (("flood_udp", "expected flood_udp"), ("none", "benign capture with 6")):
        monkeypatch.setattr(D, "load_manifest", lambda e, f=fam: {**real(e), "attack_family": f})
        with pytest.raises(ValueError, match=why):
            m3.preflight(cfg, [ICMP])


@pytest.mark.skipif(not have, reason="phase-3 captures not in dataset/")
def test_nan_is_an_error_not_a_missing_output():
    cfg, u = load_config(m3.CONFIG), m3.units([ICMP])
    nan = SimpleNamespace(transform=lambda x: np.where(np.arange(len(x))[:, None] == 3, np.nan, x))
    for m in ("tcn_2s", "rf_flow", "tcn_flow8"):
        with pytest.raises(ValueError, match="NaN in the model input"):
            m3.inputs(cfg["models"][m]["data"], cfg["models"][m]["model"]["family"], nan, [ICMP], u)
    with pytest.raises(ValueError, match="NaN in the model output"):
        m3.decide(1, [0], [0], np.array([[np.nan, .5]]))


def test_campaign_is_all_or_nothing_and_runs_once(monkeypatch, tmp_path, capsys):
    cfg = load_config(m3.CONFIG)
    sets, _ = fake_campaign(monkeypatch)
    (tmp_path / "sets.json").write_text(m3.json.dumps(sets))
    calls, crash = [], {"at": None, "preflight": "C23"}

    def score(cfg, frozen, exp_ids, rule="max"):
        calls.append(exp_ids[0])
        if len(calls) == crash["at"]:
            raise RuntimeError("crash")
        return {**result(cfg, lambda t, m, s: .9), "common": {"n": 1}, "units": 1, "coverage": {m: {"share": 1.0} for m in cfg["models"]}}, pd.DataFrame({"k": [0]}), {}, None, None

    def capture(cfg, e, registered):
        if crash["preflight"] and e.startswith(crash["preflight"]):
            raise ValueError("bad capture")
        return {}
    for name, f in (("SETS", tmp_path / "sets.json"), ("RESULTS", tmp_path), ("score_set", score), ("check_capture", capture), ("intensities", lambda ids: {}),
                    ("load_frozen", lambda c: calls.append("models loaded"))):
        monkeypatch.setattr(m3, name, f)
    with pytest.raises(ValueError, match="nothing scored"):
        m3.campaign(cfg)
    assert calls == []  # a bad capture in the last set stops the run before a model is loaded
    crash.update(at=9, preflight=None)
    with pytest.raises(RuntimeError):
        m3.campaign(cfg)
    assert [p.name for p in tmp_path.iterdir()] == ["sets.json"] and capsys.readouterr().out == ""  # nothing seen, nothing left
    crash["at"] = None
    m3.campaign(cfg)
    assert len(list((tmp_path / "E-M3-CMP-2").glob("metrics_*.json"))) == 6 and not m3.staging(tmp_path / "E-M3-CMP-2").exists()
    with pytest.raises(SystemExit):
        m3.campaign(cfg)
    (tmp_path / "E-M3-CMP-2").rename(m3.staging(tmp_path / "E-M3-CMP-2"))  # as if a scoring had broken off while writing
    with pytest.raises(SystemExit):
        m3.campaign(cfg)


def test_partial_campaign_is_refused():
    with pytest.raises(ValueError, match="six registered sets"):
        m3.check_sets({"A19": {"condition": "A", "seed": 19, "exp_ids": []}})
