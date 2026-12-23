import numpy as np
import pytest

from models.novelty import p4


def bins(*pkts):
    return [{f: 0 for f in p4.P.timebins.FEATURES} | {"fwd_pkts": n} for n in pkts]


def test_observation_starts_at_the_first_packet():
    watch, judged = p4.observed(bins(0, 0, 3, 0, 1, 9, 2), n=3)
    assert watch.tolist() == [False, False, True, True, True, False, False]
    assert judged.tolist() == [False] * 6 + [True]


def test_a_device_that_never_sends_is_never_judged():
    watch, judged = p4.observed(bins(0, 0, 0), n=2)
    assert not watch.any() and not judged.any()


def test_only_judged_bins_get_a_score():
    rows = bins(0, 5, 6, 0, 6, 60)
    X = p4.P.matrix(rows)
    s = p4.judge_unseen(X, *p4.observed(rows, n=2))
    assert np.isnan(s[:4]).all() and s[4] == 0 and s[5] > 0


@pytest.mark.parametrize("values, limit, sign, want", [([0.05, 0.05], 0.05, -1, "met"), ([0.05, 0.051], 0.05, -1, "mixed"), ([0.6, 0.6], 0.7, 1, "not met"), ([0.7, None], 0.7, 1, "mixed")])
def test_verdict_needs_both_sets(values, limit, sign, want):
    assert p4.verdict(values, limit, sign) == want


def cell(v):
    return {"mean": v, "by_seed": [v, v, v]}


def result(fpr=0.01, recall=0.9, attacking=0.01, frozen=0.01):
    def rates(att):
        return {"unseen_fpr": {v: cell(fpr) for v in p4.UNSEEN}, "known_idle_fpr": {"a": cell(0.0)}, "attacking_device_fpr": cell(att),
                "recall_condition_a": cell(0.95), "recall_condition_d": cell(0.6), "unseen_recall": cell(recall)}
    seed = {"recall": 0.8, "fpr": 0.004, "recall_at_fpr_1": 0.8, "softmax_recall_at_fpr_1": 0.1}
    return {"method": rates(attacking), "baselines": {"frozen_classifier": rates(frozen)}}, {"x": {"mean": seed, "seeds": [seed] * 3}}


def supported(a, b=None, fa=None):
    f = fa or result()[1]
    return p4.verdicts({"P4-29": a, "P4-31": b or a}, {"P4-29": f, "P4-31": f})


def test_never_flagging_a_new_device_does_not_pass():
    r = supported(result(fpr=0.0, recall=0.0)[0])
    assert not r["E-P4-1"]["supported"] and r["E-P4-2"]["supported"]


def test_one_bad_device_in_one_set_is_enough_to_fail():
    good, bad = result()[0], result()[0]
    bad["method"]["unseen_fpr"]["camera-01"] = cell(0.06)
    assert supported(good)["E-P4-1"]["supported"]
    r = supported(good, bad)["E-P4-1"]
    assert not r["supported"] and r["rows"]["L unseen FPR camera-01"]["verdict"] == "mixed"
    assert r["rows"]["L unseen FPR camera-01"]["seeds_on_the_wrong_side"] == ["P4-31/s0", "P4-31/s1", "P4-31/s2"]


def test_the_attacking_device_is_compared_with_the_frozen_model():
    name = "L attacking device FPR against the frozen model"
    assert supported(result(attacking=0.01, frozen=0.01)[0])["E-P4-1"]["rows"][name]["verdict"] == "met"
    assert supported(result(attacking=0.02, frozen=0.01)[0])["E-P4-1"]["rows"][name]["verdict"] == "not met"


def test_a_missing_rate_is_never_met():
    assert p4.verdict([None, None], [None, None], -1) == "not met"


def test_one_family_model_with_false_alarms_is_not_averaged_away():
    f = result()[1]
    loud = {**f["x"]["mean"], "fpr": 0.02}
    f = {**{f"f{i}": f["x"] for i in range(6)}, "loud": {"mean": loud, "seeds": [loud] * 3}}
    assert not supported(result()[0], fa=f)["E-P4-2"]["supported"]


@pytest.mark.parametrize("row, attack_bins, ok", [("unseen_after", range(12, 14), True), ("unseen_after", range(9, 12), False), ("unseen_inside", range(4, 6), True), ("unseen_inside", range(9, 12), False)])
def test_attack_must_fall_where_the_capture_says(monkeypatch, row, attack_bins, ok):
    import pandas as pd
    n = 20
    u = pd.DataFrame([(v, "flood_udp" if v == "camera-01" and k in attack_bins else "benign") for v in p4.UNSEEN for k in range(n)], columns=["device_id", "family"])
    monkeypatch.setattr(p4.observed, "__defaults__", (10,))
    monkeypatch.setattr(p4.D, "load_manifest", lambda e: {"p4_row": row, "pair": {"device_id": "camera-01"}})
    monkeypatch.setattr(p4.m3, "units", lambda ids: u)
    monkeypatch.setattr(p4.m3, "bins", lambda e, s: (bins(*[1] * n * len(p4.UNSEEN)),))
    if ok:
        p4.check_timing("x")
    else:
        with pytest.raises(ValueError):
            p4.check_timing("x")


def test_nothing_is_published_if_the_second_result_cannot_be_written(tmp_path):
    out = [tmp_path / "E-P4-1", tmp_path / "E-P4-2"]
    with pytest.raises(TypeError):
        p4.write_both(out, {}, {"E-P4-1": {}, "E-P4-2": {}}, {}, {}, {"bad": object()}, {}, {})
    assert not out[0].exists() and not out[1].exists()
